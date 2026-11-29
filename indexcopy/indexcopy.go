package indexcopy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"blackmere.dev/skim/version"
)

const (
	magic = "BMIX\x01"

	signingContext = "blackmere index copy 1\n"

	bodyTitle = "blackmere index copy"
	bodyForm  = "1"

	keyIDLen  = 8
	headerLen = len(magic) + keyIDLen + ed25519.SignatureSize

	MaxFile = 64 << 20

	MaxBody = 512 << 20

	maxLine = 4 << 20

	minEntryLine = 9

	maxName    = 214
	maxVersion = 128
	maxRecord  = 64
	maxNote    = 300

	maxIncidents = 64
)

const (
	NPM  = "npm"
	PyPI = "pypi"
)

type Flagged struct {
	Version string

	MoveTo string
}

type Range struct {
	From string

	To string

	Through bool
}

type Entry struct {
	Ecosystem string
	Name      string

	All bool

	Versions []Flagged

	Ranges []Range

	Records []string

	Since string

	Note string

	Incidents []Incident
}

type Incident struct {
	Since string

	Records []string

	All      bool
	Versions []Flagged
	Ranges   []Range

	Title string
}

type Head struct {
	Made time.Time

	Seq uint64
}

type Copy struct {
	Head
	entries map[string]*Entry
}

var ErrSignature = errors.New("the copy of the Index is not signed by a key this program trusts")

func (c *Copy) Len() int { return len(c.entries) }

func (c *Copy) Lookup(ecosystem, name string) (*Entry, bool) {
	e, ok := c.entries[key(ecosystem, CanonName(ecosystem, name))]
	return e, ok
}

func (c *Copy) Entries() []*Entry {
	entries := make([]*Entry, 0, len(c.entries))
	for _, e := range c.entries {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return before(entries[i], entries[j]) })
	return entries
}

func (e *Entry) Flags(v string) (moveTo string, flagged bool) {
	return flags(e.Ecosystem, e.All, e.Versions, e.Ranges, v)
}

func (e *Entry) History() []Incident {
	if len(e.Incidents) > 0 {
		return e.Incidents
	}
	records := slices.Clone(e.Records)
	slices.Sort(records)
	return []Incident{{Since: e.Since, Records: records, All: e.All, Versions: e.Versions, Ranges: e.Ranges, Title: e.Note}}
}

func (i *Incident) Flags(ecosystem, v string) bool {
	_, flagged := flags(ecosystem, i.All, i.Versions, i.Ranges, v)
	return flagged
}

func flags(ecosystem string, all bool, versions []Flagged, ranges []Range, v string) (moveTo string, flagged bool) {
	if all {
		return "", true
	}
	v = version.Canon(ecosystem, v)
	for _, f := range versions {
		if f.Version == v {
			return f.MoveTo, true
		}
	}
	for _, r := range ranges {
		if r.holds(ecosystem, v) {
			if !r.Through {
				return r.To, true
			}
			return "", true
		}
	}
	return "", false
}

func (r Range) holds(ecosystem, v string) bool {
	if r.From != "" {
		if c, ok := version.Compare(ecosystem, v, r.From); !ok || c < 0 {
			return false
		}
	}
	if r.To != "" {
		c, ok := version.Compare(ecosystem, v, r.To)
		if !ok || c > 0 || (c == 0 && !r.Through) {
			return false
		}
	}
	return true
}

func key(ecosystem, name string) string { return ecosystem + "\t" + name }

func KeyID(pub ed25519.PublicKey) [keyIDLen]byte {
	sum := sha256.Sum256(pub)
	var id [keyIDLen]byte
	copy(id[:], sum[:keyIDLen])
	return id
}

func (e *Entry) validate() error {
	if e.Ecosystem != NPM && e.Ecosystem != PyPI {
		return fmt.Errorf("ecosystem %q is neither %q nor %q", e.Ecosystem, NPM, PyPI)
	}
	if err := plainWord("name", e.Name, maxName, ""); err != nil {
		return err
	}
	if e.Name != CanonName(e.Ecosystem, e.Name) {
		return fmt.Errorf("name %q is not written the way %s compares names", e.Name, e.Ecosystem)
	}
	if err := e.flaggedValid("an entry", e.All, e.Versions, e.Ranges); err != nil {
		return fmt.Errorf("%s: %w", e.Name, err)
	}
	if len(e.Records) == 0 {
		return fmt.Errorf("%s: an entry stands on at least one public record", e.Name)
	}
	for _, r := range e.Records {
		if err := plainWord("record", r, maxRecord, ","); err != nil {
			return fmt.Errorf("%s: %w", e.Name, err)
		}
	}
	if e.Since != "" && !isDay(e.Since) {
		return fmt.Errorf("%s: %q is not a day written as YYYY-MM-DD", e.Name, e.Since)
	}
	if err := plainLine("the note", e.Note); err != nil {
		return fmt.Errorf("%s: %w", e.Name, err)
	}
	return e.incidentsValid()
}

func (e *Entry) flaggedValid(what string, all bool, versions []Flagged, ranges []Range) error {
	switch named := len(versions)+len(ranges) > 0; {
	case all && named:
		return fmt.Errorf("%s flags every version or names versions, one of the two", what)
	case !all && !named:
		return fmt.Errorf("%s flags nothing", what)
	}
	seen := make(map[string]bool, len(versions))
	for _, f := range versions {
		if err := e.versionWord("version", f.Version); err != nil {
			return err
		}
		if seen[f.Version] {
			return fmt.Errorf("version %q is there twice", f.Version)
		}
		seen[f.Version] = true
		if f.MoveTo != "" {
			if err := plainWord("version to move to", f.MoveTo, maxVersion, versionNot); err != nil {
				return err
			}
			if strings.Contains(f.MoveTo, "..") {
				return fmt.Errorf("the version to move to %q has two dots in a row", f.MoveTo)
			}
		}
	}
	for _, r := range ranges {
		if r.From == "" && r.To == "" {
			return errors.New("a stretch with no start and no end is every version, and is written as that")
		}
		if r.To == "" && r.Through {
			return errors.New("a stretch with no end cannot run through its end")
		}
		for _, end := range []string{r.From, r.To} {
			if end == "" {
				continue
			}
			if err := e.versionWord("end of a stretch", end); err != nil {
				return err
			}

			if _, ok := version.Compare(e.Ecosystem, end, end); !ok {
				return fmt.Errorf("%q is not a version %s can put in order", end, e.Ecosystem)
			}
		}
		if r.From != "" && r.To != "" {
			if c, _ := version.Compare(e.Ecosystem, r.From, r.To); c > 0 || (c == 0 && !r.Through) {
				return fmt.Errorf("the stretch %q to %q holds no version", r.From, r.To)
			}
		}
	}
	return nil
}

func (e *Entry) incidentsValid() error {
	switch n := len(e.Incidents); {
	case n == 0:
		return nil
	case n == 1:
		return fmt.Errorf("%s: an entry with one incident carries none: its history is the entry itself", e.Name)
	case n > maxIncidents:
		return fmt.Errorf("%s: %d incidents, more than the %d an entry may have", e.Name, n, maxIncidents)
	}
	ofEntry := make(map[string]bool, len(e.Records))
	for _, r := range e.Records {
		ofEntry[r] = true
	}
	in := make(map[string]int, len(e.Records))
	for i := range e.Incidents {
		incident := &e.Incidents[i]
		what := fmt.Sprintf("%s, incident %d", e.Name, i+1)
		if incident.Since != "" && !isDay(incident.Since) {
			return fmt.Errorf("%s: %q is not a day written as YYYY-MM-DD", what, incident.Since)
		}
		if len(incident.Records) == 0 {
			return fmt.Errorf("%s stands on no record", what)
		}
		for j, r := range incident.Records {
			if err := plainWord("record", r, maxRecord, ","); err != nil {
				return fmt.Errorf("%s: %w", what, err)
			}
			if j > 0 && incident.Records[j-1] >= r {
				return fmt.Errorf("%s: its records are not sorted, or one is there twice", what)
			}
			if !ofEntry[r] {
				return fmt.Errorf("%s: %s is not among the entry's records", what, r)
			}
			if other, twice := in[r]; twice {
				return fmt.Errorf("%s: %s is in incident %d as well", what, r, other)
			}
			in[r] = i + 1
		}
		if err := e.flaggedValid("the incident", incident.All, incident.Versions, incident.Ranges); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		if err := plainLine("the title", incident.Title); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		if i > 0 && !incidentBefore(&e.Incidents[i-1], incident) {
			return fmt.Errorf("%s is out of order: incidents go by day, one with no day last, then by first record", what)
		}
	}
	for _, r := range e.Records {
		if _, ok := in[r]; !ok {
			return fmt.Errorf("%s: the record %s is in no incident", e.Name, r)
		}
	}
	return nil
}

func incidentBefore(a, b *Incident) bool {
	switch {
	case a.Since == b.Since:
		return a.Records[0] < b.Records[0]
	case a.Since == "":
		return false
	case b.Since == "":
		return true
	}
	return a.Since < b.Since
}

func isDay(s string) bool {
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

func plainLine(what, s string) error {
	if len(s) > maxNote {
		return fmt.Errorf("%s is longer than %d bytes", what, maxNote)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\uFFFD' {
			return fmt.Errorf("%s has a character that is not text", what)
		}
	}
	return nil
}

const versionNot = ",>*="

func (e *Entry) versionWord(what, v string) error {
	if err := plainWord(what, v, maxVersion, versionNot); err != nil {
		return fmt.Errorf("%s: %w", e.Name, err)
	}
	if strings.Contains(v, "..") {
		return fmt.Errorf("%s: the %s %q has two dots in a row", e.Name, what, v)
	}
	if v != version.Canon(e.Ecosystem, v) {
		return fmt.Errorf("%s: the %s %q is not written the way %s compares versions", e.Name, what, v, e.Ecosystem)
	}
	return nil
}

func plainWord(what, s string, max int, not string) error {
	if s == "" {
		return fmt.Errorf("the %s is empty", what)
	}
	if len(s) > max {
		return fmt.Errorf("the %s is longer than %d bytes", what, max)
	}

	for i := range len(s) {
		if b := s[i]; b <= 0x20 || b >= 0x7f || strings.IndexByte(not, b) >= 0 {
			return fmt.Errorf("the %s %q has a character it may not have", what, s)
		}
	}
	return nil
}
