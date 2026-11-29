package machine

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"blackmere.dev/skim/find"
)

type Env struct {
	Home string

	Getenv func(string) string

	GOOS string

	Root string
}

func Current(goos string) Env {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	return Env{Home: home, Getenv: os.Getenv, GOOS: goos, Root: string(filepath.Separator)}
}

type Place struct {
	anchor string
	parts  []string
}

func (p Place) Join(parts ...string) Place {
	if p.anchor == "" {
		return p
	}
	return Place{anchor: p.anchor, parts: append(append([]string{}, p.parts...), parts...)}
}

func (e Env) Var(name string, parts ...string) Place {
	return Place{anchor: e.Getenv(name)}.Join(parts...)
}

func (e Env) InHome(parts ...string) Place {
	return Place{anchor: e.Home}.Join(parts...)
}

func (e Env) System(parts ...string) Place {
	return Place{anchor: e.Root}.Join(parts...)
}

func First(places ...Place) Place {
	for _, p := range places {
		if p.anchor != "" {
			return p
		}
	}
	return Place{}
}

func (e Env) Folders(p Place) []string {
	if p.anchor == "" {
		return nil
	}
	matches, err := filepath.Glob(filepath.Join(append([]string{p.anchor}, p.parts...)...))
	if err != nil {
		return nil
	}
	sort.Strings(matches)
	var out []string
	for _, m := range matches {
		if !linked(p.anchor, m) {
			out = append(out, m)
		}
	}
	return out
}

func linked(anchor, path string) bool {
	rel, err := filepath.Rel(anchor, path)
	if err != nil {
		return true
	}
	at := anchor
	var info os.FileInfo
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		at = filepath.Join(at, part)
		info, err = os.Lstat(at)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return info == nil || !info.IsDir()
}

func (e Env) Shown(path string) string {
	if e.Home != "" {
		if rel, err := filepath.Rel(e.Home, path); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			path = filepath.Join("~", rel)
		}
	}
	return find.Printable(filepath.ToSlash(path))
}
