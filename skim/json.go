package skim

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"blackmere.dev/skim/check"
	"blackmere.dev/skim/indexcopy"
	"blackmere.dev/skim/lockfile"
)

type jsonFinding struct {
	Name    string `json:"name"`
	Version string `json:"version"`

	MoveTo    string `json:"move_to,omitempty"`
	Remove    bool   `json:"remove,omitempty"`
	Ecosystem string `json:"ecosystem"`

	Level    string   `json:"level"`
	Lockfile string   `json:"lockfile"`
	Line     int      `json:"line,omitempty"`
	Registry string   `json:"registry,omitempty"`
	Records  []string `json:"records"`
	Since    string   `json:"since,omitempty"`

	Why              string `json:"why,omitempty"`
	UnderReviewUntil string `json:"under_review_until,omitempty"`

	Note  string `json:"note,omitempty"`
	Until string `json:"until,omitempty"`

	Kind     string `json:"kind,omitempty"`
	Where    string `json:"where,omitempty"`
	LeftOver bool   `json:"left_over,omitempty"`
}

type jsonLockfile struct {
	Path           string `json:"path"`
	Format         string `json:"format,omitempty"`
	Packages       int    `json:"packages"`
	Checked        int    `json:"checked"`
	NoExactVersion int    `json:"no_exact_version,omitempty"`
	NotARegistry   int    `json:"not_from_a_registry,omitempty"`
	Compromised    int    `json:"compromised"`
	ForReview      int    `json:"for_review,omitempty"`
	SetAside       int    `json:"set_aside,omitempty"`
	NotChecked     string `json:"not_checked,omitempty"`

	Kind          string `json:"kind,omitempty"`
	OnThisMachine bool   `json:"on_this_machine,omitempty"`
	NotRead       int    `json:"not_read,omitempty"`
	LeftOver      int    `json:"left_over,omitempty"`
}

type jsonIndex struct {
	Made  string `json:"made"`
	Seq   uint64 `json:"seq"`
	Names int    `json:"names"`
}

type jsonList struct {
	Made     string `json:"made"`
	Seq      uint64 `json:"seq"`
	Releases int    `json:"releases"`
}

type jsonReport struct {
	Compromised []jsonFinding `json:"compromised"`

	ForReview []jsonFinding  `json:"for_review"`
	SetAside  []jsonFinding  `json:"set_aside,omitempty"`
	Lockfiles []jsonLockfile `json:"lockfiles"`

	NotChecked []string  `json:"not_checked,omitempty"`
	Index      jsonIndex `json:"index"`

	SuspiciousList        *jsonList `json:"suspicious_list,omitempty"`
	SuspiciousListNotRead string    `json:"suspicious_list_not_read,omitempty"`
	FailOn                string    `json:"fail_on"`
	ExitCode              int       `json:"exit_code"`
}

type jsonFailure struct {
	NotChecked []string `json:"not_checked"`
	ExitCode   int      `json:"exit_code"`
}

func JSON(w io.Writer, r Report, c *indexcopy.Copy) error {
	out := jsonReport{
		Compromised: []jsonFinding{},
		ForReview:   []jsonFinding{},
		Lockfiles:   []jsonLockfile{},
		Index:       jsonIndex{Made: c.Made.UTC().Format(time.RFC3339), Seq: c.Seq, Names: c.Len()},
		FailOn:      r.FailOn.String(),
		ExitCode:    r.ExitCode(),
	}
	if r.List != nil {
		out.SuspiciousList = &jsonList{Made: r.List.Made.UTC().Format(time.RFC3339), Seq: r.List.Seq, Releases: r.List.Len()}
	} else {
		out.SuspiciousListNotRead = r.ListProblem
	}
	for _, l := range r.Lockfiles {
		out.Lockfiles = append(out.Lockfiles, jsonLockfile{
			Path: l.Path, Format: l.Format, Packages: l.Named, Checked: l.Checked,
			NoExactVersion: l.Unpinned, NotARegistry: l.NotRegistry,
			Compromised: len(l.Findings), ForReview: len(l.ForReview), SetAside: len(l.Aside), NotChecked: l.Problem,
			Kind: l.Kind, OnThisMachine: l.OnMachine, NotRead: l.Unread, LeftOver: len(l.LeftOver),
		})
		if l.Problem != "" {
			out.NotChecked = append(out.NotChecked, l.Path+": "+l.Problem)
		}
		for _, pkg := range l.Undecided {
			out.NotChecked = append(out.NotChecked, l.Path+": "+shownPackage(pkg)+": "+UndecidedWhy(pkg))
		}
		if l.Unread > 0 {
			out.NotChecked = append(out.NotChecked, fmt.Sprintf("%s: %d whose name and version could not be read", l.Path, l.Unread))
		}
		deep := func(finding jsonFinding, pkg lockfile.Package) jsonFinding {
			finding.Kind, finding.Where, finding.LeftOver = l.Kind, pkg.Where, l.LeftOver[shownPackage(pkg)]
			return finding
		}
		for _, f := range l.Findings {
			finding := deep(findingOf(f, l.Path), f.Package)
			if entry, ok := l.Expired[shownPackage(f.Package)]; ok {
				finding.Note, finding.Until = entry.Note, entry.Until
			}
			out.Compromised = append(out.Compromised, finding)
		}
		for _, f := range l.ForReview {
			finding := deep(findingOf(f, l.Path), f.Package)
			if entry, ok := l.Expired[shownPackage(f.Package)]; ok {
				finding.Note, finding.Until = entry.Note, entry.Until
			}
			out.ForReview = append(out.ForReview, finding)
		}
		for _, a := range l.Aside {
			finding := deep(findingOf(a.Finding, l.Path), a.Finding.Package)
			finding.Note, finding.Until = a.Entry.Note, a.Entry.Until
			out.SetAside = append(out.SetAside, finding)
		}
	}
	out.NotChecked = append(out.NotChecked, r.NotChecked...)
	return encode(w, out)
}

func JSONFailure(w io.Writer, why string) error {
	return encode(w, jsonFailure{NotChecked: []string{why}, ExitCode: ExitNotChecked})
}

func findingOf(f check.Finding, path string) jsonFinding {
	finding := jsonFinding{
		Name: f.Package.Name, Version: f.Package.Version, Remove: f.Remove,
		Ecosystem: f.Package.Ecosystem, Level: f.Level.String(), Lockfile: path, Line: f.Package.Line,
		Records: f.Records, Since: f.Since,
	}
	if !f.Remove {
		finding.MoveTo = f.MoveTo
	}
	if f.Level == check.Suspicious {
		finding.Why, finding.UnderReviewUntil = f.Note, f.Until
	}
	if f.Package.From == lockfile.OtherRegistry {
		finding.Registry = f.Package.Registry
	}
	if finding.Records == nil {
		finding.Records = []string{}
	}
	return finding
}

func encode(w io.Writer, v any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(v)
}
