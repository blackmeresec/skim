package skim

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"blackmere.dev/skim/lockfile"
)

func isDeep(r Report) bool {
	for _, l := range r.Lockfiles {
		if l.Kind != "" {
			return true
		}
	}
	return false
}

func label(l Lockfile) string {
	if l.Kind == Cache {
		return l.Path + " (" + l.Format + ")"
	}
	return l.Path
}

func deepText(p *printer, rows []Lockfile) {
	var project, onMachine []Lockfile
	width := 0
	for _, l := range rows {
		width = max(width, utf8.RuneCountInString(label(l)))
		if l.OnMachine {
			onMachine = append(onMachine, l)
		} else {
			project = append(project, l)
		}
	}
	section := func(title string, rows []Lockfile) {
		if len(rows) == 0 {
			return
		}
		p.line("%s", title)
		for _, l := range rows {
			p.line("  %s%s", pad(label(l), width+2), deepStatus(l))
		}
	}
	section("In this project", project)
	if len(project) > 0 && len(onMachine) > 0 {
		p.line("")
	}
	section("On this machine", onMachine)
	for _, l := range rows {
		if l.Problem == "" && len(l.Findings) == 0 && len(l.ForReview) == 0 && len(l.Aside) == 0 && len(l.Undecided) == 0 && l.Unread == 0 && len(l.LeftOver) == 0 && l.Checked == l.Named {
			continue
		}
		p.line("")
		p.line("%s", label(l))
		if l.Problem != "" {
			p.row("  not checked", l.Problem)
		}
		gaps(p, l)
		findings(p, l)
	}
}

func deepStatus(l Lockfile) string {
	s := status(l)
	if l.Problem != "" && l.Named > 0 {
		s += fmt.Sprintf(", %d read", l.Named)
	}
	if l.Problem == "" && l.Unpinned+l.NotRegistry+l.Unread == 0 {
		s += " (" + count(l.Named, "package") + ")"
	}
	if n := len(l.LeftOver); n > 0 {
		s += fmt.Sprintf(", %d left over", n)
	}
	return s
}

func where(p *printer, l Lockfile, pkg lockfile.Package) {
	switch l.Kind {
	case Installed:
		p.row("  installed at", pkg.Where)
		if l.LeftOver[shownPackage(pkg)] {
			p.row("  left over", l.LeftOverOf+" no longer names it: it is still installed")
		}
	case Source:
		p.row("  named at", pkg.Where)
	case Cache:
		p.row("  downloaded", strings.TrimPrefix(pkg.Where, "downloaded ")+", into "+l.Format)
		p.row("  if it was installed", "its code may have run on this machine")
	}
}
