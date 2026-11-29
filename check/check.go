package check

import (
	"time"

	"blackmere.dev/skim/indexcopy"
	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/version"
)

type Level int

const (
	Confirmed Level = iota

	Suspicious
)

func (l Level) String() string {
	if l == Suspicious {
		return "suspicious"
	}
	return "confirmed"
}

func LevelOf(s string) (Level, bool) {
	switch s {
	case "confirmed":
		return Confirmed, true
	case "suspicious":
		return Suspicious, true
	}
	return Confirmed, false
}

type Against struct {
	Copy *indexcopy.Copy

	List *indexcopy.SuspiciousList

	Today time.Time
}

type Finding struct {
	Package lockfile.Package

	Level Level

	Remove bool

	MoveTo string

	Records []string

	Since string

	Note string

	Until string
}

type Result struct {
	Checked int

	Findings []Finding

	Suspicious []Finding

	Undecided []lockfile.Package
}

func Run(packages []lockfile.Package, a Against) Result {
	result := Result{Checked: len(packages)}
	for _, p := range packages {
		if entry, ok := a.Copy.Lookup(p.Ecosystem, p.Name); ok {
			moveTo, flagged := entry.Flags(p.Version)
			if flagged {
				result.Findings = append(result.Findings, Finding{
					Package: p,
					Level:   Confirmed,
					Remove:  entry.All,
					MoveTo:  moveTo,
					Records: entry.Records,
					Since:   entry.Since,
					Note:    entry.Note,
				})
				continue
			}
			if len(entry.Ranges) > 0 {
				if _, ordered := version.Compare(p.Ecosystem, p.Version, p.Version); !ordered {
					result.Undecided = append(result.Undecided, p)
				}
			}
		}
		if a.List == nil {
			continue
		}
		if s, ok := a.List.Lookup(p.Ecosystem, p.Name, p.Version, a.Today); ok {
			result.Suspicious = append(result.Suspicious, Finding{
				Package: p,
				Level:   Suspicious,
				Records: []string{s.Review},
				Since:   s.Flagged,
				Note:    s.Note,
				Until:   s.Until,
			})
		}
	}
	return result
}
