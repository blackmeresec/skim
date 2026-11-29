package caches

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"blackmere.dev/skim/find"
	"blackmere.dev/skim/lockfile"
)

type Cache struct {
	Path string

	Shown string

	What string
	kind kind
}

type kind int

const (
	npmCache kind = iota + 1
	yarnClassic
	yarnBerry
	pnpmStore
	bunCache
	denoCache
	pipCache
	uvCache
)

var whats = map[kind]string{
	npmCache:    "npm's cache",
	yarnClassic: "yarn's cache",
	yarnBerry:   "yarn's cache",
	pnpmStore:   "pnpm's store",
	bunCache:    "bun's cache",
	denoCache:   "Deno's cache",
	pipCache:    "pip's cache",
	uvCache:     "uv's cache",
}

var (
	maxEntries  = 5_000_000
	maxIndex    = 64 << 20
	maxManifest = 1 << 20
	maxMembers  = 100_000
	maxArchive  = int64(4 << 30)
	maxExpanded = int64(8 << 20)
	cacheDepth  = 8
)

var ErrTooMany = fmt.Errorf("it holds more entries than Skim reads: %w", lockfile.ErrTooLarge)

func Read(c Cache) (lockfile.Result, error) {
	if info, err := os.Lstat(c.Path); err != nil {
		return lockfile.Result{Format: c.What}, reason(err)
	} else if !info.IsDir() {
		return lockfile.Result{Format: c.What}, errors.New("it is a link or not a folder, and Skim follows no link")
	}
	r := &reader{}
	var err error
	switch c.kind {
	case npmCache:
		err = r.npm(c.Path)
	case yarnClassic:
		err = r.yarnClassic(c.Path)
	case yarnBerry:
		err = r.yarnBerry(c.Path)
	case pnpmStore:
		err = r.pnpm(c.Path)
	case bunCache:
		err = r.bun(c.Path)
	case denoCache:
		err = r.deno(c.Path)
	case pipCache:
		err = r.pip(c.Path)
	case uvCache:
		err = r.uv(c.Path)
	default:
		err = errors.New("not a cache Skim reads")
	}

	sort.SliceStable(r.packages, func(i, j int) bool { return r.packages[i].Where < r.packages[j].Where })
	return lockfile.Result{Packages: lockfile.Finish(r.packages), Unread: r.unread, Format: c.What}, err
}

type reader struct {
	seen     int
	packages []lockfile.Package
	unread   int
}

func (r *reader) list(dir string) ([]fs.DirEntry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if r.seen += len(entries); r.seen > maxEntries {
		return nil, ErrTooMany
	}
	return entries, nil
}

func (r *reader) files(dir string, depth int, each func(path string, info fs.FileInfo)) error {
	if depth < 0 {
		return nil
	}
	entries, err := r.list(dir)
	if err != nil {
		if errors.Is(err, lockfile.ErrTooLarge) {
			return err
		}
		return fmt.Errorf("%s: %w", find.Printable(filepath.Base(dir)), reason(err))
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		switch {
		case e.Type()&fs.ModeSymlink != 0:
		case e.IsDir():
			if err := r.files(path, depth-1, each); err != nil {
				return err
			}
		case e.Type().IsRegular():
			info, err := e.Info()
			if err != nil {
				r.unread++
				continue
			}
			each(path, info)
		}
	}
	return nil
}

func (r *reader) folders(dir string) ([]fs.DirEntry, error) {
	entries, err := r.list(dir)
	if err != nil {
		return nil, err
	}
	var out []fs.DirEntry
	for _, e := range entries {
		if e.IsDir() && e.Type()&fs.ModeSymlink == 0 {
			out = append(out, e)
		}
	}
	return out, nil
}

func (r *reader) keep(ecosystem, name, version string, from lockfile.From, registry string, day time.Time) {
	if !lockfile.PlainField(name) || !lockfile.PlainField(version) || (registry != "" && !lockfile.PlainField(registry)) {
		r.unread++
		return
	}
	if len(r.packages) >= lockfile.MaxPackages {
		r.unread++
		return
	}
	r.packages = append(r.packages, lockfile.Package{
		Ecosystem: ecosystem, Name: name, Version: version, From: from, Registry: registry,
		Where: "downloaded " + day.UTC().Format("2006-01-02"),
	})
}

func modified(path string) time.Time {
	info, err := os.Lstat(path)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

func reason(err error) error {
	var pathError *fs.PathError
	if errors.As(err, &pathError) {
		return pathError.Err
	}
	return err
}

func hasAnySuffix(s string, suffixes ...string) bool {
	for _, suffix := range suffixes {
		if strings.HasSuffix(s, suffix) {
			return true
		}
	}
	return false
}
