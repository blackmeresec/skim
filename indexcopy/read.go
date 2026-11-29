package indexcopy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

func Open(data []byte, trusted []ed25519.PublicKey) (*Copy, error) {
	if len(data) > MaxFile {
		return nil, fmt.Errorf("the copy of the Index is %d bytes, over the %d this program takes", len(data), MaxFile)
	}
	if len(data) < headerLen || string(data[:len(magic)]) != magic {
		return nil, ErrSignature
	}
	id := data[len(magic) : len(magic)+keyIDLen]
	signature := data[len(magic)+keyIDLen : headerLen]
	payload := data[headerLen:]

	held := false
	for _, key := range trusted {
		if len(key) != ed25519.PublicKeySize {
			continue
		}
		if want := KeyID(key); !bytes.Equal(id, want[:]) {
			continue
		}
		if ed25519.Verify(key, signed(payload), signature) {
			held = true
			break
		}
	}
	if !held {
		return nil, ErrSignature
	}

	zr, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("the copy of the Index is signed but cannot be read: %w", err)
	}

	zr.Multistream(false)
	body, err := io.ReadAll(io.LimitReader(zr, MaxBody+1))
	if err != nil {
		return nil, fmt.Errorf("the copy of the Index is signed but cannot be read: %w", err)
	}
	if len(body) > MaxBody {
		return nil, fmt.Errorf("the copy of the Index is larger than the %d bytes this program takes", MaxBody)
	}
	return parse(body)
}

func parse(body []byte) (*Copy, error) {
	lines := bufio.NewScanner(bytes.NewReader(body))
	lines.Buffer(make([]byte, 0, 64<<10), maxLine)

	if !lines.Scan() {
		return nil, errors.New("the copy of the Index is empty")
	}
	title, form, _ := strings.Cut(lines.Text(), "\t")
	if title != bodyTitle {
		return nil, errors.New("the copy of the Index does not begin as one")
	}
	if form != bodyForm {
		return nil, fmt.Errorf("the copy of the Index is written in form %q, which this version of the program cannot read: a newer one can", form)
	}

	var (
		c        = &Copy{}
		declared = -1
		haveMade bool
	)
	for lines.Scan() {
		line := lines.Text()
		if line == "" {
			break
		}
		name, value, _ := strings.Cut(line, "\t")
		switch name {
		case "made":

			made, err := time.Parse(time.RFC3339, value)
			if err != nil || made.IsZero() || made.UTC().Format(time.RFC3339) != value {
				return nil, fmt.Errorf("the copy of the Index has a time that is not one: %q", value)
			}
			c.Made, haveMade = made.UTC(), true
		case "seq":
			seq, err := strconv.ParseUint(value, 10, 64)
			if err != nil || seq == 0 {
				return nil, fmt.Errorf("the copy of the Index has a sequence number that is not one: %q", value)
			}
			c.Seq = seq
		case "entries":
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("the copy of the Index has a count that is not one: %q", value)
			}
			declared = n
		}
	}
	if !haveMade || c.Seq == 0 || declared < 0 {
		return nil, errors.New("the copy of the Index does not say when it was made, its sequence number or how many entries it has")
	}

	if most := len(body) / minEntryLine; declared > most {
		return nil, fmt.Errorf("the copy of the Index says it has %d entries and is too small to hold them", declared)
	}
	c.entries = make(map[string]*Entry, declared)
	var last *Entry
	for lines.Scan() {
		e, err := entryOf(lines.Text())
		if err != nil {
			return nil, fmt.Errorf("the copy of the Index, entry %d: %w", len(c.entries)+1, err)
		}
		if last != nil && !before(last, e) {
			return nil, fmt.Errorf("the copy of the Index, entry %d: %s %s is out of order or there twice", len(c.entries)+1, e.Ecosystem, e.Name)
		}
		c.entries[key(e.Ecosystem, e.Name)] = e
		last = e
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("the copy of the Index has a line that cannot be read: %w", err)
	}
	if len(c.entries) != declared {
		return nil, fmt.Errorf("the copy of the Index says it has %d entries and has %d", declared, len(c.entries))
	}
	return c, nil
}

func entryOf(line string) (*Entry, error) {
	fields := strings.Split(line, "\t")
	if len(fields) < 4 {
		return nil, errors.New("fewer fields than an entry has")
	}
	e := &Entry{Ecosystem: fields[0], Name: fields[1]}
	e.All, e.Versions, e.Ranges = flaggedOf(fields[2])
	e.Records = strings.Split(fields[3], ",")
	if len(fields) > 4 {
		e.Since = fields[4]
	}
	if len(fields) > 5 {
		e.Note = fields[5]
	}
	if len(fields) > 6 {
		incidents, err := incidentsOf(fields[6:])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", fields[1], err)
		}
		e.Incidents = incidents
	}
	if err := e.validate(); err != nil {
		return nil, err
	}
	return e, nil
}

func flaggedOf(field string) (all bool, versions []Flagged, ranges []Range) {
	if field == "*" {
		return true, nil, nil
	}
	for _, item := range strings.Split(field, ",") {
		if from, to, stretch := strings.Cut(item, ".."); stretch {
			to, through := strings.CutPrefix(to, "=")
			ranges = append(ranges, Range{From: from, To: to, Through: through})
			continue
		}
		exact, moveTo, _ := strings.Cut(item, ">")
		versions = append(versions, Flagged{Version: exact, MoveTo: moveTo})
	}
	return false, versions, ranges
}

func incidentsOf(fields []string) ([]Incident, error) {
	n, err := strconv.Atoi(fields[0])
	if err != nil || strconv.Itoa(n) != fields[0] || n < 2 || n > maxIncidents {
		return nil, fmt.Errorf("the count of incidents %q is not a number from 2 to %d", fields[0], maxIncidents)
	}
	if len(fields)-1 < n {
		return nil, fmt.Errorf("it says %d incidents and has %d", n, len(fields)-1)
	}
	incidents := make([]Incident, 0, n)
	for i, field := range fields[1 : 1+n] {
		parts := strings.SplitN(field, " ", 4)
		if len(parts) != 4 {
			return nil, fmt.Errorf("incident %d is not a day, records, what it flags and a title, separated by spaces", i+1)
		}
		in := Incident{Records: strings.Split(parts[1], ","), Title: parts[3]}
		switch parts[0] {
		case noDay:
		case "":
			return nil, fmt.Errorf("incident %d has an empty day: no day is written %q", i+1, noDay)
		default:
			in.Since = parts[0]
		}
		in.All, in.Versions, in.Ranges = flaggedOf(parts[2])
		incidents = append(incidents, in)
	}
	return incidents, nil
}
