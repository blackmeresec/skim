package indexcopy

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"blackmere.dev/skim/version"
)

const MaxReviewDays = 14

var ErrSuspiciousSignature = errors.New("the suspicious list is not signed by a key this program trusts")

type Suspect struct {
	Ecosystem string
	Name      string
	Version   string

	Review string

	Flagged string

	Until string

	Note string
}

type SuspiciousList struct {
	Head

	suspects map[string][]*Suspect
	n        int
}

func OpenSuspicious(data []byte, trusted []ed25519.PublicKey) (*SuspiciousList, error) {
	body, err := openSigned(data, trusted, theList)
	if err != nil {
		return nil, err
	}
	return parseSuspicious(body)
}

func WriteSuspicious(w io.Writer, head Head, suspects []Suspect, key ed25519.PrivateKey) error {
	if err := checkSealing(head, key, theList); err != nil {
		return err
	}
	made := head.Made.UTC().Format(dayLayout)
	sorted := make([]*Suspect, len(suspects))
	for i := range suspects {
		s := &suspects[i]
		if err := s.validate(); err != nil {
			return fmt.Errorf("release %d: %w", i, err)
		}
		if s.Until < made {
			return fmt.Errorf("%s %s %s: its last day on the list, %s, is before the list is made", s.Ecosystem, s.Name, s.Version, s.Until)
		}
		sorted[i] = s
	}
	sort.Slice(sorted, func(i, j int) bool { return suspectBefore(sorted[i], sorted[j]) })
	for i := 1; i < len(sorted); i++ {
		if !suspectBefore(sorted[i-1], sorted[i]) {
			return fmt.Errorf("%s %s %s is there twice", sorted[i].Ecosystem, sorted[i].Name, sorted[i].Version)
		}
	}

	var body bytes.Buffer
	writeHead(&body, head, len(sorted), theList)
	for _, s := range sorted {
		body.WriteString(strings.Join([]string{s.Ecosystem, s.Name, s.Version, s.Review, s.Flagged, s.Until, s.Note}, "\t"))
		body.WriteByte('\n')
	}
	return writeSigned(w, body.Bytes(), key, theList)
}

func (l *SuspiciousList) Len() int { return l.n }

func (l *SuspiciousList) Lookup(ecosystem, name, v string, today time.Time) (*Suspect, bool) {
	day := today.UTC().Format(dayLayout)
	v = version.Canon(ecosystem, v)
	for _, s := range l.suspects[key(ecosystem, CanonName(ecosystem, name))] {
		if s.Version == v && day <= s.Until {
			return s, true
		}
	}
	return nil, false
}

func (l *SuspiciousList) Suspects() []*Suspect {
	all := make([]*Suspect, 0, l.n)
	for _, ss := range l.suspects {
		all = append(all, ss...)
	}
	sort.Slice(all, func(i, j int) bool { return suspectBefore(all[i], all[j]) })
	return all
}

const dayLayout = "2006-01-02"

func parseSuspicious(body []byte) (*SuspiciousList, error) {
	s := lines(body)
	head, declared, err := readHead(s, body, theList)
	if err != nil {
		return nil, err
	}
	l := &SuspiciousList{Head: head, suspects: make(map[string][]*Suspect, declared)}
	var last *Suspect
	for s.Scan() {
		sus, err := suspectOf(s.Text())
		if err != nil {
			return nil, fmt.Errorf("the suspicious list, entry %d: %w", l.n+1, err)
		}
		if last != nil && !suspectBefore(last, sus) {
			return nil, fmt.Errorf("the suspicious list, entry %d: %s %s %s is out of order or there twice", l.n+1, sus.Ecosystem, sus.Name, sus.Version)
		}
		k := key(sus.Ecosystem, sus.Name)
		l.suspects[k] = append(l.suspects[k], sus)
		l.n++
		last = sus
	}
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("the suspicious list has a line that cannot be read: %w", err)
	}
	if l.n != declared {
		return nil, fmt.Errorf("the suspicious list says it has %d entries and has %d", declared, l.n)
	}
	return l, nil
}

func suspectOf(line string) (*Suspect, error) {
	fields := strings.Split(line, "\t")
	if len(fields) < 7 {
		return nil, errors.New("fewer fields than a release on the list has")
	}
	s := &Suspect{
		Ecosystem: fields[0],
		Name:      fields[1],
		Version:   fields[2],
		Review:    fields[3],
		Flagged:   fields[4],
		Until:     fields[5],
		Note:      fields[6],
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Suspect) validate() error {
	e := &Entry{Ecosystem: s.Ecosystem, Name: s.Name}
	if s.Ecosystem != NPM && s.Ecosystem != PyPI {
		return fmt.Errorf("ecosystem %q is neither %q nor %q", s.Ecosystem, NPM, PyPI)
	}
	if err := plainWord("name", s.Name, maxName, ""); err != nil {
		return err
	}
	if s.Name != CanonName(s.Ecosystem, s.Name) {
		return fmt.Errorf("name %q is not written the way %s compares names", s.Name, s.Ecosystem)
	}
	if err := e.versionWord("version", s.Version); err != nil {
		return err
	}
	if err := plainWord("review", s.Review, maxRecord, ","); err != nil {
		return fmt.Errorf("%s: %w", s.Name, err)
	}
	flagged, err := time.Parse(dayLayout, s.Flagged)
	if err != nil || flagged.Format(dayLayout) != s.Flagged {
		return fmt.Errorf("%s: the day it was flagged, %q, is not a day written as YYYY-MM-DD", s.Name, s.Flagged)
	}
	until, err := time.Parse(dayLayout, s.Until)
	if err != nil || until.Format(dayLayout) != s.Until {
		return fmt.Errorf("%s: its last day on the list, %q, is not a day written as YYYY-MM-DD", s.Name, s.Until)
	}
	if until.Before(flagged) {
		return fmt.Errorf("%s: its last day on the list, %s, is before it was flagged, %s", s.Name, s.Until, s.Flagged)
	}
	if until.After(flagged.AddDate(0, 0, MaxReviewDays)) {
		return fmt.Errorf("%s: its last day on the list, %s, is more than %d days after it was flagged, %s", s.Name, s.Until, MaxReviewDays, s.Flagged)
	}
	if s.Note == "" {
		return fmt.Errorf("%s: a release on the list says why it is there", s.Name)
	}
	if err := plainLine("the note", s.Note); err != nil {
		return fmt.Errorf("%s: %w", s.Name, err)
	}
	return nil
}

func suspectBefore(a, b *Suspect) bool {
	if a.Ecosystem != b.Ecosystem {
		return a.Ecosystem < b.Ecosystem
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.Version < b.Version
}
