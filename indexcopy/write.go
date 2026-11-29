package indexcopy

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

func Write(w io.Writer, head Head, entries []Entry, key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("the signing key is not an Ed25519 private key")
	}
	if head.Seq == 0 {
		return errors.New("a copy needs a sequence number above zero")
	}
	if head.Made.IsZero() {
		return errors.New("a copy needs the time it was made")
	}

	sorted := make([]*Entry, len(entries))
	for i := range entries {
		if err := entries[i].validate(); err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		sorted[i] = &entries[i]
	}
	sort.Slice(sorted, func(i, j int) bool { return before(sorted[i], sorted[j]) })
	for i := 1; i < len(sorted); i++ {
		if !before(sorted[i-1], sorted[i]) {
			return fmt.Errorf("%s %s is there twice", sorted[i].Ecosystem, sorted[i].Name)
		}
	}

	var body bytes.Buffer
	fmt.Fprintf(&body, "%s\t%s\n", bodyTitle, bodyForm)
	fmt.Fprintf(&body, "made\t%s\n", head.Made.UTC().Format(time.RFC3339))
	fmt.Fprintf(&body, "seq\t%d\n", head.Seq)
	fmt.Fprintf(&body, "entries\t%d\n", len(sorted))
	body.WriteByte('\n')
	for _, e := range sorted {
		line := e.line()

		if len(line)+1 > maxLine {
			return fmt.Errorf("%s %s: its line is %d bytes, over the %d a reader takes", e.Ecosystem, e.Name, len(line)+1, maxLine)
		}
		body.WriteString(line)
		body.WriteByte('\n')
	}
	if body.Len() > MaxBody {
		return fmt.Errorf("the body is %d bytes, over the %d a reader takes", body.Len(), MaxBody)
	}

	var payload bytes.Buffer
	zw, err := gzip.NewWriterLevel(&payload, gzip.BestCompression)
	if err != nil {
		return err
	}
	if _, err := zw.Write(body.Bytes()); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if headerLen+payload.Len() > MaxFile {
		return fmt.Errorf("the copy is %d bytes, over the %d a reader takes", headerLen+payload.Len(), MaxFile)
	}

	public, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return errors.New("the signing key has no Ed25519 public half")
	}
	id := KeyID(public)
	signature := ed25519.Sign(key, signed(payload.Bytes()))

	for _, part := range [][]byte{[]byte(magic), id[:], signature, payload.Bytes()} {
		if _, err := w.Write(part); err != nil {
			return err
		}
	}
	return nil
}

func signed(payload []byte) []byte {
	message := make([]byte, 0, len(signingContext)+len(payload))
	message = append(message, signingContext...)
	return append(message, payload...)
}

func before(a, b *Entry) bool {
	if a.Ecosystem != b.Ecosystem {
		return a.Ecosystem < b.Ecosystem
	}
	return a.Name < b.Name
}

func (e *Entry) line() string {
	fields := []string{e.Ecosystem, e.Name, flaggedField(e.All, e.Versions, e.Ranges), strings.Join(e.Records, ","), e.Since, e.Note}
	if len(e.Incidents) > 0 {
		fields = append(fields, strconv.Itoa(len(e.Incidents)))
		for _, in := range e.Incidents {
			day := in.Since
			if day == "" {
				day = noDay
			}
			fields = append(fields, day+" "+strings.Join(in.Records, ",")+" "+flaggedField(in.All, in.Versions, in.Ranges)+" "+in.Title)
		}
	}
	return strings.Join(fields, "\t")
}

const noDay = "-"

func flaggedField(all bool, versions []Flagged, ranges []Range) string {
	if all {
		return "*"
	}
	items := make([]string, 0, len(versions)+len(ranges))
	for _, f := range versions {
		item := f.Version
		if f.MoveTo != "" {
			item += ">" + f.MoveTo
		}
		items = append(items, item)
	}
	for _, r := range ranges {
		item := r.From + ".."
		if r.Through {
			item += "="
		}
		items = append(items, item+r.To)
	}
	sort.Strings(items)
	return strings.Join(items, ",")
}
