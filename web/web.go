package web

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"blackmere.dev/skim/check"
	"blackmere.dev/skim/find"
	"blackmere.dev/skim/indexcopy"
	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/skim"
)

const (
	StateClear = "clear"

	StateCompromised = "compromised"

	StateUndecided = "undecided"

	StateListed = "listed"

	StateUnknown = "unknown"
)

const (
	maxName    = 214
	maxVersion = 128
)

type Engine struct {
	copy  *indexcopy.Copy
	index Index
}

type Index struct {
	Made string `json:"made"`

	Seq uint64 `json:"seq"`

	Names int `json:"names"`
	NPM   int `json:"npm"`
	PyPI  int `json:"pypi"`
}

type File struct {
	File string `json:"file"`

	Format string `json:"format,omitempty"`

	Packages         int `json:"packages"`
	Checked          int `json:"checked"`
	NoExactVersion   int `json:"no_exact_version"`
	NotFromARegistry int `json:"not_from_a_registry"`
	Compromised      int `json:"compromised"`
	Undecided        int `json:"undecided"`

	NotChecked string `json:"not_checked,omitempty"`

	ExitCode int `json:"exit_code"`

	Rows []Row `json:"rows"`
}

type Row struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`

	Registry string `json:"registry,omitempty"`

	Line  int    `json:"line,omitempty"`
	State string `json:"state"`

	MoveTo  string   `json:"move_to,omitempty"`
	Remove  bool     `json:"remove,omitempty"`
	Records []string `json:"records,omitempty"`
	Since   string   `json:"since,omitempty"`
	Note    string   `json:"note,omitempty"`
}

type Package struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Answers []Answer `json:"answers"`
}

type Answer struct {
	Ecosystem string `json:"ecosystem"`
	State     string `json:"state"`

	MoveTo  string   `json:"move_to,omitempty"`
	Remove  bool     `json:"remove,omitempty"`
	Records []string `json:"records,omitempty"`
	Since   string   `json:"since,omitempty"`
	Note    string   `json:"note,omitempty"`

	Flagged *Flagged `json:"flagged,omitempty"`

	History []Incident `json:"history,omitempty"`
}

type Incident struct {
	Since   string   `json:"since,omitempty"`
	Records []string `json:"records"`
	Title   string   `json:"title,omitempty"`
	Flagged *Flagged `json:"flagged"`

	Holds bool `json:"holds,omitempty"`
}

type Flagged struct {
	All       bool             `json:"all,omitempty"`
	Versions  []FlaggedVersion `json:"versions,omitempty"`
	Stretches []Stretch        `json:"stretches,omitempty"`
}

type FlaggedVersion struct {
	Version string `json:"version"`
	MoveTo  string `json:"move_to,omitempty"`
}

type Stretch struct {
	From    string `json:"from,omitempty"`
	To      string `json:"to,omitempty"`
	Through bool   `json:"through,omitempty"`
}

func Open(data []byte, trusted []ed25519.PublicKey) (*Engine, error) {
	c, err := indexcopy.Open(data, trusted)
	if err != nil {
		return nil, err
	}
	index := Index{Made: c.Made.UTC().Format(time.RFC3339), Seq: c.Seq, Names: c.Len()}
	for _, e := range c.Entries() {
		switch e.Ecosystem {
		case indexcopy.NPM:
			index.NPM++
		case indexcopy.PyPI:
			index.PyPI++
		}
	}
	return &Engine{copy: c, index: index}, nil
}

func (e *Engine) Index() Index { return e.index }

func (e *Engine) Lockfile(name string, data []byte) File {
	base := name[strings.LastIndexAny(name, `/\`)+1:]
	l, packages := skim.CheckBytes(find.Printable(base), find.FormatOfNamed(base), data, check.Against{Copy: e.copy})
	return File{
		File:             l.Path,
		Format:           l.Format,
		Packages:         l.Named,
		Checked:          l.Checked,
		NoExactVersion:   l.Unpinned,
		NotFromARegistry: l.NotRegistry,
		Compromised:      len(l.Findings),
		Undecided:        len(l.Undecided),
		NotChecked:       l.Problem,

		ExitCode: skim.Report{Lockfiles: []skim.Lockfile{l}}.ExitCode(),
		Rows:     rows(l, packages),
	}
}

func rows(l skim.Lockfile, packages []lockfile.Package) []Row {
	found := make(map[lockfile.Package]check.Finding, len(l.Findings))
	for _, f := range l.Findings {
		found[f.Package] = f
	}
	undecided := make(map[lockfile.Package]bool, len(l.Undecided))
	for _, p := range l.Undecided {
		undecided[p] = true
	}
	out := make([]Row, 0, len(packages))
	for _, p := range packages {
		row := Row{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Line: p.Line, State: StateClear}
		if p.From == lockfile.OtherRegistry {
			row.Registry = p.Registry
		}
		if f, ok := found[p]; ok {
			row.State, row.Remove, row.Records, row.Since, row.Note = StateCompromised, f.Remove, f.Records, f.Since, f.Note
			if !f.Remove {
				row.MoveTo = f.MoveTo
			}
		} else if undecided[p] {
			row.State = StateUndecided
		}
		out = append(out, row)
	}
	return out
}

func (e *Engine) Package(ecosystem, name, version string) (Package, error) {
	var ecosystems []string
	switch ecosystem {
	case lockfile.NPM, lockfile.PyPI:
		ecosystems = []string{ecosystem}
	case "":
		ecosystems = []string{lockfile.NPM, lockfile.PyPI}
	default:
		return Package{}, fmt.Errorf("%q is not an ecosystem Skim knows: ask for %q, %q, or both", ecosystem, lockfile.NPM, lockfile.PyPI)
	}
	if name == "" {
		return Package{}, errors.New("the name is empty")
	}
	if err := askable("name", name, maxName); err != nil {
		return Package{}, err
	}
	if err := askable("version", version, maxVersion); err != nil {
		return Package{}, err
	}
	answers := make([]Answer, 0, len(ecosystems))
	for _, eco := range ecosystems {
		answers = append(answers, e.answer(eco, name, version))
	}
	return Package{Name: name, Version: version, Answers: answers}, nil
}

func askable(what, s string, max int) error {
	if len(s) > max {
		return fmt.Errorf("the %s is longer than %d bytes, and none in the Index is", what, max)
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return fmt.Errorf("the %s has white space or a control character in it, and none in the Index has", what)
		}
	}
	return nil
}

func (e *Engine) answer(ecosystem, name, version string) Answer {
	entry, ok := e.copy.Lookup(ecosystem, name)
	if !ok {
		return Answer{Ecosystem: ecosystem, State: StateUnknown}
	}
	a := Answer{
		Ecosystem: ecosystem, State: StateListed, Records: entry.Records, Since: entry.Since, Note: entry.Note,
		Flagged: flaggedOf(entry.All, entry.Versions, entry.Ranges), History: historyOf(entry, version),
	}
	if version == "" {
		return a
	}
	result := check.Run([]lockfile.Package{{Ecosystem: ecosystem, Name: name, Version: version, From: lockfile.Public}}, check.Against{Copy: e.copy})
	switch {
	case len(result.Findings) > 0:
		f := result.Findings[0]
		a.State, a.Remove, a.Records, a.Since, a.Note = StateCompromised, f.Remove, f.Records, f.Since, f.Note
		if !f.Remove {
			a.MoveTo = f.MoveTo
		}
	case len(result.Undecided) > 0:
		a.State = StateUndecided
	default:
		a.State = StateClear
	}
	return a
}

func historyOf(entry *indexcopy.Entry, version string) []Incident {
	history := entry.History()
	out := make([]Incident, 0, len(history))
	for i := range history {
		incident := &history[i]
		out = append(out, Incident{
			Since: incident.Since, Records: incident.Records, Title: incident.Title,
			Flagged: flaggedOf(incident.All, incident.Versions, incident.Ranges),
			Holds:   version != "" && incident.Flags(entry.Ecosystem, version),
		})
	}
	return out
}

func flaggedOf(all bool, versions []indexcopy.Flagged, ranges []indexcopy.Range) *Flagged {
	if all {
		return &Flagged{All: true}
	}
	f := &Flagged{}
	if len(versions) > 0 {
		f.Versions = make([]FlaggedVersion, 0, len(versions))
		for _, v := range versions {
			f.Versions = append(f.Versions, FlaggedVersion{Version: v.Version, MoveTo: v.MoveTo})
		}
	}
	if len(ranges) > 0 {
		f.Stretches = make([]Stretch, 0, len(ranges))
		for _, r := range ranges {
			f.Stretches = append(f.Stretches, Stretch{From: r.From, To: r.To, Through: r.Through})
		}
	}
	return f
}
