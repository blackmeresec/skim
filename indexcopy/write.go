package indexcopy

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

func Write(w io.Writer, head Head, entries []Entry, key ed25519.PrivateKey) error {
	if err := checkSealing(head, key, theCopy); err != nil {
		return err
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
	writeHead(&body, head, len(sorted), theCopy)
	for _, e := range sorted {
		line := e.line()

		if len(line)+1 > maxLine {
			return fmt.Errorf("%s %s: its line is %d bytes, over the %d a reader takes", e.Ecosystem, e.Name, len(line)+1, maxLine)
		}
		body.WriteString(line)
		body.WriteByte('\n')
	}
	return writeSigned(w, body.Bytes(), key, theCopy)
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
