package skim

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"blackmere.dev/skim/check"
	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/setaside"
)

const (
	markClear      = "✓"
	markFinding    = "✗"
	markNotChecked = "?"
	markAside      = "-"
	markReview     = "!"
)

const column = 26

type printer struct {
	w   io.Writer
	err error
}

func (p *printer) line(format string, a ...any) {
	if p.err != nil {
		return
	}
	_, p.err = fmt.Fprintf(p.w, format+"\n", a...)
}

func (p *printer) row(label, value string) {
	p.line("%s%s", pad(label, column), value)
}

func pad(s string, width int) string {
	gap := width - utf8.RuneCountInString(s)
	if gap < 2 {
		gap = 2
	}
	return s + strings.Repeat(" ", gap)
}

func Text(w io.Writer, r Report) error {
	p := &printer{w: w}
	switch {
	case isDeep(r):
		deepText(p, r.Lockfiles)
	case len(r.Lockfiles) == 0:
	case len(r.Lockfiles) == 1:
		one(p, r.Lockfiles[0])
	default:
		many(p, r.Lockfiles)
	}
	if len(r.NotChecked) > 0 {
		if len(r.Lockfiles) > 0 {
			p.line("")
		}
		for _, what := range r.NotChecked {
			p.line("%s %s", markNotChecked, what)
		}
	}
	p.line("")
	p.line("%s", lastLine(r))
	return p.err
}

func lastLine(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d compromised.", r.Compromised())
	if n := r.ForReview(); n > 0 {
		fmt.Fprintf(&b, " %d suspicious, for review.", n)
	}
	if n := r.SetAside(); n > 0 {
		fmt.Fprintf(&b, " %d set aside.", n)
	}
	if n := r.Unchecked(); n > 0 {
		fmt.Fprintf(&b, " %d not checked.", n)
	}
	fmt.Fprintf(&b, " Exit code %d.", r.ExitCode())
	return b.String()
}

func one(p *printer, l Lockfile) {
	if l.Problem != "" {
		p.row(l.Path, "not checked")
		p.row("  why", l.Problem)
		return
	}
	p.row(l.Path, count(l.Named, "package"))
	p.row("Checking", fmt.Sprintf("%d/%d", l.Checked, l.Named))
	gaps(p, l)
	p.line("")
	findings(p, l)
	switch {
	case len(l.Findings) > 0:
	case len(l.Aside) > 0 || len(l.Undecided) > 0 || len(l.ForReview) > 0:
		p.line("")
		p.row(markClear+" every other package", "clear")
	default:
		p.row(markClear+" every package", "clear")
	}
}

func many(p *printer, lockfiles []Lockfile) {
	width := 0
	for _, l := range lockfiles {
		width = max(width, utf8.RuneCountInString(l.Path))
	}
	for _, l := range lockfiles {
		p.line("%s%s", pad(l.Path, width+4), status(l))
	}
	for _, l := range lockfiles {
		if l.Problem == "" && len(l.Findings) == 0 && len(l.ForReview) == 0 && len(l.Aside) == 0 && len(l.Undecided) == 0 && l.Checked == l.Named {
			continue
		}
		p.line("")
		p.line("%s", l.Path)
		if l.Problem != "" {
			p.row("  not checked", l.Problem)
			continue
		}
		gaps(p, l)
		findings(p, l)
	}
}

func status(l Lockfile) string {
	if l.Problem != "" {
		return markNotChecked + " not checked"
	}
	var parts []string
	if n := len(l.Findings); n > 0 {
		parts = append(parts, fmt.Sprintf("%d compromised", n))
	}
	if n := len(l.ForReview); n > 0 {
		parts = append(parts, fmt.Sprintf("%d suspicious", n))
	}
	if n := len(l.Undecided); n > 0 {
		parts = append(parts, fmt.Sprintf("%d not checked", n))
	}
	mark := markClear
	switch {
	case len(l.Findings) > 0:
		mark = markFinding
	case len(l.Undecided) > 0:
		mark = markNotChecked
	case len(l.ForReview) > 0:
		mark = markReview
	}
	s := mark + " clear"
	if len(parts) > 0 {
		s = mark + " " + strings.Join(parts, ", ")
	}
	if n := len(l.Aside); n > 0 {
		s += fmt.Sprintf(", %d set aside", n)
	}
	if l.Unpinned+l.NotRegistry > 0 {
		s += fmt.Sprintf(" (%d of %d checked)", l.Checked, l.Named)
	}
	return s
}

func gaps(p *printer, l Lockfile) {
	if l.Unpinned > 0 {
		p.row("  not checked", fmt.Sprintf("%d with no exact version", l.Unpinned))
	}
	if l.NotRegistry > 0 {
		p.row("  not checked", fmt.Sprintf("%d not from a registry", l.NotRegistry))
	}
	if l.Unread > 0 {
		p.row("  not checked", fmt.Sprintf("%d whose name and version could not be read", l.Unread))
	}
	if n := len(l.LeftOver); n > 0 && len(l.Findings)+len(l.ForReview) == 0 {
		p.row("  left over", fmt.Sprintf("%s that %s no longer names, still installed", count(n, "package"), l.LeftOverOf))
	}
}

func findings(p *printer, l Lockfile) {
	first := true
	gap := func() {
		if !first {
			p.line("")
		}
		first = false
	}
	for _, f := range l.Findings {
		gap()
		shown := shownPackage(f.Package)
		p.row(markFinding+" "+shown, "compromised")
		switch {
		case f.Remove:
			p.row("  remove it", "every version of "+f.Package.Name+" is the compromise")
		case f.MoveTo != "":
			p.row("  move to", f.MoveTo)
		default:
			p.row("  move to", "the record names no version")
		}
		from(p, l, f)
	}
	for _, f := range l.ForReview {
		gap()
		p.row(markReview+" "+shownPackage(f.Package), "suspicious, not proven")
		p.row("  why", f.Note)
		p.row("  flagged", f.Since+" by Blackmere's watcher; under review until "+f.Until)
		from(p, l, f)
	}
	for _, a := range l.Aside {
		gap()
		what := "set aside until " + a.Entry.Until
		if a.Finding.Level == check.Suspicious {
			what = "suspicious, " + what
		}
		p.row(markAside+" "+shownPackage(a.Finding.Package), what)
		p.row("  note", a.Entry.Note)
	}
	for _, pkg := range l.Undecided {
		gap()
		p.row(markNotChecked+" "+shownPackage(pkg), "not checked")
		p.row("  why", UndecidedWhy(pkg))
	}
}

func from(p *printer, l Lockfile, f check.Finding) {
	if f.Package.From == lockfile.OtherRegistry {
		p.row("  from", f.Package.Registry+", not the public registry")
	}
	where(p, l, f.Package)
	if entry, ok := l.Expired[shownPackage(f.Package)]; ok {
		p.row("  set aside", "until "+entry.Until+", which has passed")
	}
}

func shownPackage(pkg lockfile.Package) string {
	return setaside.Shown(pkg.Ecosystem, pkg.Name, pkg.Version)
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func Hook(w io.Writer, r Report) error {
	p := &printer{w: w}
	code := r.ExitCode()
	if code == ExitClear && r.ForReview() == 0 {
		return nil
	}
	for _, l := range r.Lockfiles {
		for _, f := range l.Findings {
			p.line("%s %s is compromised", markFinding, shownPackage(f.Package))
		}
	}
	for _, l := range r.Lockfiles {
		for _, f := range l.ForReview {
			if r.FailOn == check.Suspicious {
				p.line("%s %s is suspicious: %s", markFinding, shownPackage(f.Package), f.Note)
			} else {
				p.line("%s %s is suspicious, for review: %s", markReview, shownPackage(f.Package), f.Note)
			}
		}
	}
	if code == ExitClear {
		return p.err
	}
	for _, l := range r.Lockfiles {
		if l.Problem != "" {
			p.line("%s %s was not checked: %s", markNotChecked, l.Path, l.Problem)
		}
		for _, pkg := range l.Undecided {
			p.line("%s %s was not checked: %s", markNotChecked, shownPackage(pkg), UndecidedWhy(pkg))
		}
	}
	for _, what := range r.NotChecked {
		p.line("%s %s", markNotChecked, what)
	}
	p.line("Nothing was committed.")
	return p.err
}
