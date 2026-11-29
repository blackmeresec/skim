package skim

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"blackmere.dev/skim/check"
	"blackmere.dev/skim/find"
	"blackmere.dev/skim/indexcopy"
	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/lockfile/npmlock"
	"blackmere.dev/skim/lockfile/pnpmlock"
	"blackmere.dev/skim/lockfile/requirements"
	"blackmere.dev/skim/lockfile/yarnlock"
	"blackmere.dev/skim/machine"
	"blackmere.dev/skim/setaside"
)

const (
	ExitClear      = 0
	ExitFinding    = 1
	ExitNotChecked = 2
)

var readers = map[string]func([]byte) (lockfile.Result, error){
	find.NPMLock:      npmlock.Read,
	find.PnpmLock:     pnpmlock.Read,
	find.YarnLock:     yarnlock.Read,
	find.Requirements: requirements.Read,
}

type Options struct {
	Paths []string

	Copy *indexcopy.Copy

	List        *indexcopy.SuspiciousList
	ListProblem string

	FailOn check.Level

	Aside *setaside.List

	Today time.Time

	Deep bool

	Machine machine.Env
}

func (o Options) against() check.Against {
	return check.Against{Copy: o.Copy, List: o.List, Today: o.Today}
}

type SetAside struct {
	Finding check.Finding
	Entry   setaside.Entry
}

type Lockfile struct {
	Path string

	Format string

	Named       int
	Checked     int
	Unpinned    int
	NotRegistry int

	Findings []check.Finding

	ForReview []check.Finding

	Expired map[string]setaside.Entry

	Aside []SetAside

	Undecided []lockfile.Package

	Problem string

	Kind string

	OnMachine bool

	Unread int

	LeftOver   map[string]bool
	LeftOverOf string
}

type Report struct {
	Lockfiles []Lockfile

	NotChecked []string

	Unused []setaside.Entry

	FailOn check.Level

	List        *indexcopy.SuspiciousList
	ListProblem string
}

func (r Report) Compromised() int {
	n := 0
	for _, l := range r.Lockfiles {
		n += len(l.Findings)
	}
	return n
}

func (r Report) ForReview() int {
	n := 0
	for _, l := range r.Lockfiles {
		n += len(l.ForReview)
	}
	return n
}

func (r Report) SetAside() int {
	n := 0
	for _, l := range r.Lockfiles {
		n += len(l.Aside)
	}
	return n
}

func (r Report) Unchecked() int {
	n := len(r.NotChecked)
	for _, l := range r.Lockfiles {
		if l.Problem != "" {
			n++
		}
		n += len(l.Undecided) + l.Unread
	}
	return n
}

func UndecidedWhy(p lockfile.Package) string {
	return "some versions of " + p.Name + " are compromised, and this is not a version that can be told from them"
}

func (r Report) ExitCode() int {
	switch {
	case r.Compromised() > 0:
		return ExitFinding
	case r.FailOn == check.Suspicious && r.ForReview() > 0:
		return ExitFinding
	case r.Unchecked() > 0:
		return ExitNotChecked
	}
	return ExitClear
}

func Run(opts Options) Report {
	report := Report{FailOn: opts.FailOn, List: opts.List, ListProblem: opts.ListProblem}
	if opts.List == nil && opts.FailOn == check.Suspicious {
		report.NotChecked = append(report.NotChecked, "releases under review were not looked for, and --fail-on suspicious asks for them: "+opts.ListProblem)
	}
	paths := opts.Paths
	if len(paths) == 0 {
		paths = []string{"."}
	}

	var files []find.File
	var folders []folder
	seen := map[string]bool{}
	add := func(f find.File) {
		key := filepath.Clean(f.Path)
		if !seen[key] {
			seen[key] = true
			files = append(files, f)
		}
	}
	for _, path := range paths {
		info, err := os.Lstat(path)
		switch {
		case err != nil:
			report.NotChecked = append(report.NotChecked, fmt.Sprintf("%s: %v", find.Printable(path), reason(err)))
		case info.Mode()&fs.ModeSymlink != 0:
			report.NotChecked = append(report.NotChecked, fmt.Sprintf("%s is a link, and Skim follows none: name the folder or the file itself", find.Printable(path)))
		case info.IsDir():
			found, links, err := find.In(path)
			if err != nil {
				report.NotChecked = append(report.NotChecked, fmt.Sprintf("%s could not be walked: %v", find.Printable(path), err))
				continue
			}
			prefix := ""
			if clean := filepath.Clean(path); clean != "." {
				prefix = find.Printable(filepath.ToSlash(clean)) + "/"
			}
			folders = append(folders, folder{path: path, prefix: prefix, lockfiles: len(found)})
			for _, link := range links {
				report.NotChecked = append(report.NotChecked, fmt.Sprintf("%s%s is a link, and Skim follows none: it was not read", prefix, link))
			}
			if len(found) == 0 && len(links) == 0 && !opts.Deep {
				report.NotChecked = append(report.NotChecked, fmt.Sprintf("%s has no lockfile in it that Skim reads (package-lock.json, pnpm-lock.yaml, yarn.lock, requirements.txt)", shownFolder(path)))
			}
			for _, f := range found {
				f.Shown = prefix + f.Shown
				add(f)
			}
		default:
			f, err := find.One(path)
			if err != nil {
				report.NotChecked = append(report.NotChecked, err.Error())
				continue
			}
			add(f)
		}
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i].Shown < files[j].Shown })

	against := opts.against()
	var rows []Lockfile
	pinned := map[string]*pins{}
	for _, f := range files {
		l, packages := readAndCheck(f, against)
		rows = append(rows, l)
		remember(pinned, f, packages)
	}
	if opts.Deep {
		rows = append(rows, deep(opts, folders, pinned, &report)...)
	}

	used := map[int]bool{}
	for _, l := range rows {
		l.Findings = standAside(&l, l.Findings, opts, used)
		l.ForReview = standAside(&l, l.ForReview, opts, used)
		report.Lockfiles = append(report.Lockfiles, l)
	}
	if opts.Aside != nil {
		for _, entry := range opts.Aside.Entries {
			if !used[entry.Line] {
				report.Unused = append(report.Unused, entry)
			}
		}
	}
	return report
}

func standAside(l *Lockfile, findings []check.Finding, opts Options, used map[int]bool) []check.Finding {
	standing := findings[:0]
	for _, finding := range findings {
		p := finding.Package
		entry, ok := opts.Aside.For(p.Ecosystem, p.Name, p.Version)
		switch {
		case !ok:
			standing = append(standing, finding)
		case entry.Passed(opts.Today):
			used[entry.Line] = true
			if l.Expired == nil {
				l.Expired = map[string]setaside.Entry{}
			}
			l.Expired[setaside.Shown(p.Ecosystem, p.Name, p.Version)] = entry
			standing = append(standing, finding)
		default:
			used[entry.Line] = true
			l.Aside = append(l.Aside, SetAside{Finding: finding, Entry: entry})
		}
	}
	return standing
}

func readAndCheck(f find.File, a check.Against) (Lockfile, []lockfile.Package) {
	data, err := find.Read(f)
	if err != nil {
		return Lockfile{Path: f.Shown, Problem: notRead(err)}, nil
	}
	return CheckBytes(f.Shown, f.Format, data, a)
}

func CheckBytes(shown, format string, data []byte, a check.Against) (Lockfile, []lockfile.Package) {
	l := Lockfile{Path: shown}
	read, ok := readers[format]
	switch {
	case !ok:
		l.Problem = find.NotALockfile(shown).Error()
		return l, nil
	case len(data) > lockfile.MaxFile:
		l.Problem = notRead(lockfile.ErrTooLarge)
		return l, nil
	}
	result, err := read(data)
	if err != nil {
		l.Problem = find.Printable(err.Error())
		return l, nil
	}
	l.Format = result.Format
	l.Checked = len(result.Packages)
	l.Unpinned, l.NotRegistry = result.Unpinned, result.NotRegistry
	l.Named = l.Checked + l.Unpinned + l.NotRegistry
	if l.Checked == 0 && l.Named > 0 {
		l.Problem = "nothing in it could be checked: " + gap(l)
		return l, nil
	}
	checked := check.Run(result.Packages, a)
	l.Findings, l.ForReview, l.Undecided = checked.Findings, checked.Suspicious, checked.Undecided
	l.Checked -= len(l.Undecided)
	return l, result.Packages
}

func notRead(err error) string {
	return "it could not be read: " + find.Printable(reason(err).Error())
}

func gap(l Lockfile) string {
	switch {
	case l.Unpinned > 0 && l.NotRegistry > 0:
		return fmt.Sprintf("%d with no exact version, %d not from a registry", l.Unpinned, l.NotRegistry)
	case l.Unpinned > 0:
		return fmt.Sprintf("%d with no exact version", l.Unpinned)
	}
	return fmt.Sprintf("%d not from a registry", l.NotRegistry)
}

func shownFolder(path string) string {
	if filepath.Clean(path) == "." {
		return "This folder"
	}
	return find.Printable(filepath.ToSlash(path))
}

func reason(err error) error {
	var pathError *fs.PathError
	if errors.As(err, &pathError) {
		return pathError.Err
	}
	return err
}
