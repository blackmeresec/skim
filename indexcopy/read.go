package indexcopy

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

func Open(data []byte, trusted []ed25519.PublicKey) (*Copy, error) {
	body, err := openSigned(data, trusted, theCopy)
	if err != nil {
		return nil, err
	}
	return parse(body)
}

func parse(body []byte) (*Copy, error) {
	s := lines(body)
	head, declared, err := readHead(s, body, theCopy)
	if err != nil {
		return nil, err
	}
	c := &Copy{Head: head, entries: make(map[string]*Entry, declared)}
	var last *Entry
	for s.Scan() {
		e, err := entryOf(s.Text())
		if err != nil {
			return nil, fmt.Errorf("the copy of the Index, entry %d: %w", len(c.entries)+1, err)
		}
		if last != nil && !before(last, e) {
			return nil, fmt.Errorf("the copy of the Index, entry %d: %s %s is out of order or there twice", len(c.entries)+1, e.Ecosystem, e.Name)
		}
		c.entries[key(e.Ecosystem, e.Name)] = e
		last = e
	}
	if err := s.Err(); err != nil {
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
