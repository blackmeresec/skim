package find

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"blackmere.dev/skim/lockfile"
)

const (
	NPMLock      = "npmlock"
	PnpmLock     = "pnpmlock"
	YarnLock     = "yarnlock"
	Requirements = "requirements"
)

const (
	maxDepth = 40

	maxEntries = 2_000_000

	maxLockfiles = 5_000
)

type File struct {
	Path string

	Shown string

	Format string
}

var ErrTooMany = errors.New("the folder holds more files, or lockfiles, or goes deeper, than Skim walks")

var ErrLink = errors.New("it is a link, and Skim follows none")

func FormatOf(name string) string {
	switch name {
	case "package-lock.json", "npm-shrinkwrap.json":
		return NPMLock
	case "pnpm-lock.yaml":
		return PnpmLock
	case "yarn.lock":
		return YarnLock
	case "requirements.txt":
		return Requirements
	}

	if strings.HasSuffix(name, ".txt") && (strings.HasPrefix(name, "requirements-") || strings.HasPrefix(name, "requirements_")) {
		return Requirements
	}
	return ""
}

func FormatOfNamed(name string) string {
	if format := FormatOf(name); format != "" {
		return format
	}
	if strings.HasSuffix(name, ".txt") {
		return Requirements
	}
	return ""
}

func NotALockfile(shown string) error {
	return fmt.Errorf("%s is not a lockfile Skim reads (package-lock.json, pnpm-lock.yaml, yarn.lock, requirements.txt)", shown)
}

var skipped = map[string]bool{
	"node_modules":     true,
	"bower_components": true,
	"venv":             true,
	"virtualenv":       true,
	"site-packages":    true,
	"__pycache__":      true,
}

func In(root string) (files []File, links []string, err error) {
	seen := 0
	walk := func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("%s: %w", shown(root, path), reason(walkErr))
		}
		if seen++; seen > maxEntries {
			return ErrTooMany
		}
		name := entry.Name()
		if entry.IsDir() {
			if path == root {
				return nil
			}
			if skipped[name] || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			if depth(root, path) > maxDepth {
				return ErrTooMany
			}
			return nil
		}
		format := FormatOf(name)
		if format == "" && strings.HasSuffix(name, ".txt") && filepath.Base(filepath.Dir(path)) == "requirements" {
			format = Requirements
		}
		if format == "" {
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			links = append(links, shown(root, path))
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		if len(files) >= maxLockfiles {
			return ErrTooMany
		}
		files = append(files, File{Path: path, Shown: shown(root, path), Format: format})
		return nil
	}
	if err := filepath.WalkDir(root, walk); err != nil {
		return nil, nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Shown < files[j].Shown })
	sort.Strings(links)
	return files, links, nil
}

func One(path string) (File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return File{}, fmt.Errorf("%s: %w", Printable(path), reason(err))
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return File{}, fmt.Errorf("%s is a link, and Skim follows none: name the file itself", Printable(path))
	}
	if !info.Mode().IsRegular() {
		return File{}, fmt.Errorf("%s is not a file", Printable(path))
	}
	format := FormatOfNamed(filepath.Base(path))
	if format == "" {
		return File{}, NotALockfile(Printable(path))
	}
	return File{Path: path, Shown: Printable(filepath.ToSlash(path)), Format: format}, nil
}

func Read(file File) ([]byte, error) {
	data, err := ReadFile(file.Path, lockfile.MaxFile)
	if errors.Is(err, errOverLimit) {
		return nil, lockfile.ErrTooLarge
	}
	return data, err
}

var errOverLimit = errors.New("it is larger than Skim reads")

func ReadFile(path string, limit int) (data []byte, err error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, reason(err)
	}
	if before.Mode()&fs.ModeSymlink != 0 {
		return nil, ErrLink
	}
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, reason(err)
	}
	defer func() {
		if closeErr := f.Close(); err == nil && closeErr != nil {
			data, err = nil, reason(closeErr)
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, reason(err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("it is not a file")
	}
	data, err = io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, reason(err)
	}
	if len(data) > limit {
		return nil, errOverLimit
	}
	return data, nil
}

func ReadPrefix(path string, n int) (data []byte, err error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, reason(err)
	}
	if before.Mode()&fs.ModeSymlink != 0 {
		return nil, ErrLink
	}
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, reason(err)
	}
	defer func() {
		if closeErr := f.Close(); err == nil && closeErr != nil {
			data, err = nil, reason(closeErr)
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, reason(err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("it is not a file")
	}
	data, err = io.ReadAll(io.LimitReader(f, int64(n)))
	if err != nil {
		return nil, reason(err)
	}
	return data, nil
}

func reason(err error) error {
	var pathError *fs.PathError
	if errors.As(err, &pathError) {
		return pathError.Err
	}
	return err
}

func depth(root, path string) int {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return maxDepth + 1
	}
	return strings.Count(filepath.ToSlash(rel), "/") + 1
}

func shown(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		rel = path
	}
	return Printable(filepath.ToSlash(rel))
}

func Printable(path string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0, r == '\uFFFD':
			return '?'
		case r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0xfeff:
			return '?'
		}
		return r
	}, path)
}
