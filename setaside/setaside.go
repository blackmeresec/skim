package setaside

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"blackmere.dev/skim/indexcopy"
	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/version"
)

const FileName = "skim-set-aside.txt"

const (
	MaxFile = 1 << 20

	maxEntries = 5_000

	maxNote = 300

	MaxAhead = 366 * 24 * time.Hour

	dateForm = "2006-01-02"
)

type Entry struct {
	Ecosystem string
	Name      string
	Version   string

	Note string

	Until string

	Line int

	until time.Time
}

func (e Entry) Shown() string {
	return Shown(e.Ecosystem, e.Name, e.Version)
}

func Shown(ecosystem, name, version string) string {
	if ecosystem == lockfile.PyPI {
		return name + "==" + version
	}
	return name + "@" + version
}

func (e Entry) Passed(today time.Time) bool {
	return day(today).After(e.until)
}

type List struct {
	Entries []Entry
}

var ErrInvalid = errors.New("the set-aside file is not valid")

func Parse(data []byte, today time.Time) (*List, error) {
	if len(data) > MaxFile {
		return nil, fmt.Errorf("%w: it is larger than Skim reads", ErrInvalid)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: it is not text", ErrInvalid)
	}
	list := &List{}
	seen := map[string]int{}
	var current *Entry
	var hasNote, hasUntil bool

	finish := func() error {
		if current == nil {
			return nil
		}
		switch {
		case !hasNote:
			return invalid(current.Line, "%s has no note: say why it is set aside", current.Shown())
		case !hasUntil:
			return invalid(current.Line, "%s has no date: say until when, as \"until 2027-01-01\"", current.Shown())
		}
		key := current.Ecosystem + "\x00" + current.Name + "\x00" + current.Version
		if first, ok := seen[key]; ok {
			return invalid(current.Line, "%s is set aside twice (first on line %d)", current.Shown(), first)
		}
		seen[key] = current.Line
		if len(list.Entries) >= maxEntries {
			return fmt.Errorf("%w: it sets aside more findings than Skim reads", ErrInvalid)
		}
		list.Entries = append(list.Entries, *current)
		current = nil
		return nil
	}

	number := 0
	for line := range strings.Lines(string(data)) {
		number++
		line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if !plain(line) {
			return nil, invalid(number, "it has characters in it that are not plain text")
		}
		switch {
		case strings.HasPrefix(line, "#"):
			continue
		case line == "":
			if err := finish(); err != nil {
				return nil, err
			}
			continue
		}
		word, rest, _ := strings.Cut(line, " ")
		rest = strings.TrimSpace(rest)
		if tab := strings.IndexByte(word, '\t'); tab >= 0 {
			word, rest = word[:tab], strings.TrimSpace(line[tab:])
		}
		switch word {
		case "note":
			if current == nil {
				return nil, invalid(number, "a note with no package above it")
			}
			if hasNote {
				return nil, invalid(number, "%s has two notes", current.Shown())
			}
			note := unquote(rest)
			if note == "" {
				return nil, invalid(number, "the note for %s is empty", current.Shown())
			}
			if len(note) > maxNote {
				return nil, invalid(number, "the note for %s is longer than %d characters", current.Shown(), maxNote)
			}
			current.Note, hasNote = note, true
		case "until":
			if current == nil {
				return nil, invalid(number, "a date with no package above it")
			}
			if hasUntil {
				return nil, invalid(number, "%s has two dates", current.Shown())
			}
			until, err := time.Parse(dateForm, rest)
			if err != nil {
				return nil, invalid(number, "the date for %s is not a date written like 2027-01-01", current.Shown())
			}
			if until.After(day(today).Add(MaxAhead)) {
				return nil, invalid(number, "the date for %s is more than a year away: a finding is set aside for a year at most", current.Shown())
			}
			current.Until, current.until, hasUntil = rest, until, true
		default:

			if err := finish(); err != nil {
				return nil, err
			}
			if rest != "" {
				return nil, invalid(number, "a line that is not a package, a note or a date")
			}
			entry, ok := packageAt(word)
			if !ok {
				return nil, invalid(number, "a line that is not a package at a version (name@version, or name==version on PyPI)")
			}
			entry.Line = number
			current, hasNote, hasUntil = &entry, false, false
		}
	}
	if err := finish(); err != nil {
		return nil, err
	}
	return list, nil
}

func packageAt(s string) (Entry, bool) {
	if name, version, ok := strings.Cut(s, "=="); ok {
		if !lockfile.PlainField(name) || !lockfile.PlainField(version) || strings.ContainsAny(name, "@=") || strings.Contains(version, "=") {
			return Entry{}, false
		}
		return Entry{Ecosystem: lockfile.PyPI, Name: name, Version: version}, true
	}
	at := strings.LastIndexByte(s, '@')
	if at <= 0 {
		return Entry{}, false
	}
	name, version := s[:at], s[at+1:]
	if !lockfile.PlainField(name) || !lockfile.PlainField(version) || strings.Contains(name[1:], "@") {
		return Entry{}, false
	}
	return Entry{Ecosystem: lockfile.NPM, Name: name, Version: version}, true
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	return strings.TrimSpace(s)
}

func plain(line string) bool {
	for _, r := range line {
		switch {
		case r == '\t':
		case r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0, r == utf8.RuneError:
			return false
		case r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0xfeff:
			return false
		}
	}
	return true
}

func invalid(line int, format string, a ...any) error {
	return fmt.Errorf("%w: line %d: %s", ErrInvalid, line, fmt.Sprintf(format, a...))
}

func day(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

func (l *List) For(ecosystem, name, v string) (Entry, bool) {
	if l == nil {
		return Entry{}, false
	}
	wantName, wantVersion := indexcopy.CanonName(ecosystem, name), version.Canon(ecosystem, v)
	for _, e := range l.Entries {
		if e.Ecosystem == ecosystem && indexcopy.CanonName(ecosystem, e.Name) == wantName && version.Canon(ecosystem, e.Version) == wantVersion {
			return e, true
		}
	}
	return Entry{}, false
}
