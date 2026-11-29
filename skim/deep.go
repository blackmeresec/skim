package skim

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"blackmere.dev/skim/caches"
	"blackmere.dev/skim/check"
	"blackmere.dev/skim/find"
	"blackmere.dev/skim/installed"
	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/refs"
)

const (
	Installed = "installed"

	Source = "source"

	Cache = "cache"
)

type folder struct {
	path, prefix string

	lockfiles int
}

type pins struct {
	of  string
	set map[string]bool
}

func pinKey(p lockfile.Package) string {
	return p.Ecosystem + " " + p.Name + "@" + p.Version
}

func remember(all map[string]*pins, f find.File, packages []lockfile.Package) {
	switch f.Format {
	case find.NPMLock, find.PnpmLock, find.YarnLock:
	default:
		return
	}
	dir := filepath.Clean(filepath.Dir(f.Path))
	p := all[dir]
	if p == nil {
		p = &pins{of: filepath.Base(f.Path), set: map[string]bool{}}
		all[dir] = p
	}
	for _, pkg := range packages {
		p.set[pinKey(pkg)] = true
	}
}

func deep(opts Options, folders []folder, pinned map[string]*pins, report *Report) []Lockfile {
	against := opts.against()
	var rows []Lockfile
	for _, f := range folders {
		before := len(rows)
		rows = append(rows, installedRows(f, against, pinned, report)...)
		rows = append(rows, sourceRows(f, against, report)...)
		projectCaches, err := caches.InProject(f.path, strings.TrimSuffix(f.prefix, "/"))
		if err != nil {
			report.NotChecked = append(report.NotChecked, fmt.Sprintf("%s could not be read for the caches a project keeps: %v", shownFolder(f.path), find.Printable(reason(err).Error())))
		}
		for _, c := range projectCaches {
			result, err := caches.Read(c)
			rows = append(rows, checked(c.Shown, Cache, false, result, err, against))
		}
		if len(rows) == before && f.lockfiles == 0 {
			report.NotChecked = append(report.NotChecked, fmt.Sprintf("%s has no lockfile, nothing installed and no package named in its source that Skim reads", shownFolder(f.path)))
		}
	}
	for _, t := range installed.OnMachine(opts.Machine) {
		result, err := installed.Read(t)
		rows = append(rows, checked(t.Shown, Installed, true, result, err, against))
	}
	for _, c := range caches.OnMachine(opts.Machine) {
		result, err := caches.Read(c)
		rows = append(rows, checked(c.Shown, Cache, true, result, err, against))
	}
	return rows
}

func installedRows(f folder, a check.Against, pinned map[string]*pins, report *Report) []Lockfile {
	trees, links, err := installed.InProject(f.path)
	if err != nil {
		report.NotChecked = append(report.NotChecked, fmt.Sprintf("%s could not be walked for what is installed in it: %v", shownFolder(f.path), find.Printable(reason(err).Error())))
	}
	for _, link := range links {
		report.NotChecked = append(report.NotChecked, fmt.Sprintf("%s%s is a link, and Skim follows none: it was not read", f.prefix, link))
	}
	var rows []Lockfile
	for _, t := range trees {
		t.Shown = f.prefix + t.Shown
		result, err := installed.Read(t)
		l := checked(t.Shown, Installed, false, result, err, a)
		if p := pinned[filepath.Clean(filepath.Dir(t.Path))]; p != nil && t.Kind == installed.NodeModules {
			for _, pkg := range result.Packages {
				if !p.set[pinKey(pkg)] {
					if l.LeftOver == nil {
						l.LeftOver = map[string]bool{}
					}
					l.LeftOver[shownPackage(pkg)] = true
					l.LeftOverOf = p.of
				}
			}
		}
		rows = append(rows, l)
	}
	return rows
}

func sourceRows(f folder, a check.Against, report *Report) []Lockfile {
	files, links, skipped, err := refs.In(f.path)
	if err != nil {
		report.NotChecked = append(report.NotChecked, fmt.Sprintf("%s could not be walked for packages its source names: %v", shownFolder(f.path), find.Printable(reason(err).Error())))
	}
	for _, link := range links {
		report.NotChecked = append(report.NotChecked, fmt.Sprintf("%s%s is a link, and Skim follows none: it was not read", f.prefix, link))
	}
	if skipped > 0 {
		report.NotChecked = append(report.NotChecked, fmt.Sprintf("%s holds %s larger than Skim reads for the packages they name", shownFolder(f.path), count(skipped, "source file")))
	}
	var rows []Lockfile
	for _, file := range files {
		shown := f.prefix + file.Shown
		data, err := find.ReadFile(file.Path, refs.MaxFile())
		if err != nil {
			rows = append(rows, Lockfile{Path: shown, Kind: Source, Problem: notRead(err)})
			continue
		}
		result := refs.Read(shown, file.Kind, data)
		if len(result.Packages)+result.Unpinned+result.NotRegistry == 0 {
			continue
		}
		rows = append(rows, checked(shown, Source, false, result, nil, a))
	}
	return rows
}

func checked(shown, kind string, onMachine bool, result lockfile.Result, err error, a check.Against) Lockfile {
	l := Lockfile{Path: shown, Kind: kind, OnMachine: onMachine, Format: result.Format}
	if err != nil {
		l.Problem = notRead(err)
		if errors.Is(err, lockfile.ErrTooLarge) {
			l.Problem = "it was not read whole: " + find.Printable(reason(err).Error())
		}
	}
	l.Checked = len(result.Packages)
	l.Unpinned, l.NotRegistry, l.Unread = result.Unpinned, result.NotRegistry, result.Unread
	l.Named = l.Checked + l.Unpinned + l.NotRegistry + l.Unread
	run := check.Run(result.Packages, a)
	l.Findings, l.ForReview, l.Undecided = run.Findings, run.Suspicious, run.Undecided
	l.Checked -= len(l.Undecided)
	return l
}
