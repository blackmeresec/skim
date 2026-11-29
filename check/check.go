package check

import (
	"blackmere.dev/skim/indexcopy"
	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/version"
)

type Finding struct {
	Package lockfile.Package

	Remove bool

	MoveTo string

	Records []string

	Since string

	Note string
}

type Result struct {
	Checked int

	Findings []Finding

	Undecided []lockfile.Package
}

func Run(packages []lockfile.Package, c *indexcopy.Copy) Result {
	result := Result{Checked: len(packages)}
	for _, p := range packages {
		entry, ok := c.Lookup(p.Ecosystem, p.Name)
		if !ok {
			continue
		}
		moveTo, flagged := entry.Flags(p.Version)
		if !flagged {
			if len(entry.Ranges) > 0 {
				if _, ordered := version.Compare(p.Ecosystem, p.Version, p.Version); !ordered {
					result.Undecided = append(result.Undecided, p)
				}
			}
			continue
		}
		result.Findings = append(result.Findings, Finding{
			Package: p,
			Remove:  entry.All,
			MoveTo:  moveTo,
			Records: entry.Records,
			Since:   entry.Since,
			Note:    entry.Note,
		})
	}
	return result
}
