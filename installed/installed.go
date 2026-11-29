package installed

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"blackmere.dev/skim/find"
	"blackmere.dev/skim/lockfile"
)

const (
	NodeModules = "node_modules"
	PythonEnv   = "Python environment"
)

type Tree struct {
	Path string

	Shown string

	Kind string
}

var (
	maxEntries  = 500_000
	maxManifest = 1 << 20
)

var ErrTooMany = fmt.Errorf("it holds more entries, or goes deeper, than Skim reads: %w", lockfile.ErrTooLarge)

func InProject(root string) (trees []Tree, links []string, err error) {
	w := walker{root: root}
	if err := w.find(root, 0); err != nil {
		return nil, nil, err
	}
	sort.Slice(w.trees, func(i, j int) bool { return w.trees[i].Shown < w.trees[j].Shown })
	sort.Strings(w.links)
	return w.trees, w.links, nil
}

type walker struct {
	root  string
	seen  int
	trees []Tree
	links []string
}

func (w *walker) find(dir string, depth int) error {
	if depth > lockfile.MaxDepth {
		return ErrTooMany
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("%s: %w", w.shown(dir), reason(err))
	}
	if w.seen += len(entries); w.seen > maxEntries {
		return ErrTooMany
	}
	if pythonPackages(entries) {
		w.trees = append(w.trees, Tree{Path: dir, Shown: w.shown(dir), Kind: PythonEnv})
		return nil
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		switch {
		case e.Type()&fs.ModeSymlink != 0:
			if e.Name() == "node_modules" || e.Name() == "__pypackages__" {
				w.links = append(w.links, w.shown(path))
			}
		case !e.IsDir() || e.Name() == ".git":
		case e.Name() == "node_modules":
			w.trees = append(w.trees, Tree{Path: path, Shown: w.shown(path), Kind: NodeModules})
		default:
			if err := w.find(path, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *walker) shown(path string) string {
	rel, err := filepath.Rel(w.root, path)
	if err != nil {
		rel = path
	}
	return find.Printable(filepath.ToSlash(rel))
}

func pythonPackages(entries []fs.DirEntry) bool {
	for _, e := range entries {
		if e.Type()&fs.ModeSymlink == 0 && (strings.HasSuffix(e.Name(), ".dist-info") || strings.HasSuffix(e.Name(), ".egg-info")) {
			return true
		}
	}
	return false
}

func Read(t Tree) (lockfile.Result, error) {
	if info, err := os.Lstat(t.Path); err != nil {
		return lockfile.Result{Format: t.Kind}, reason(err)
	} else if !info.IsDir() {
		return lockfile.Result{Format: t.Kind}, errors.New("it is a link or not a folder, and Skim follows no link")
	}
	r := &reader{}
	var err error
	switch t.Kind {
	case NodeModules:
		err = r.nodeModules(t.Path, t.Shown, 0)
	case PythonEnv:
		err = r.python(t.Path, t.Shown)
	default:
		err = fmt.Errorf("a tree of the kind %q is not one Skim reads", t.Kind)
	}
	result := lockfile.Result{Packages: lockfile.Finish(r.packages), Unread: r.unread, Format: t.Kind}
	return result, err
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

func (r *reader) nodeModules(dir, shown string, depth int) error {
	if depth > lockfile.MaxDepth {
		return ErrTooMany
	}
	entries, err := r.list(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		path := filepath.Join(dir, name)
		switch {
		case name == ".pnpm":
			if err := r.pnpm(path, shown+"/.pnpm", depth); err != nil {
				return err
			}
		case strings.HasPrefix(name, "."):
		case strings.HasPrefix(name, "@"):
			scoped, err := r.list(path)
			if err != nil {
				return err
			}
			for _, s := range scoped {
				if s.IsDir() && s.Type()&fs.ModeSymlink == 0 {
					if err := r.npmPackage(filepath.Join(path, s.Name()), shown+"/"+name+"/"+s.Name(), depth); err != nil {
						return err
					}
				}
			}
		default:
			if err := r.npmPackage(path, shown+"/"+name, depth); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *reader) pnpm(dir, shown string, depth int) error {
	entries, err := r.list(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 || e.Name() == "node_modules" {
			continue
		}
		inner := filepath.Join(dir, e.Name(), "node_modules")
		if info, err := os.Lstat(inner); err != nil || !info.IsDir() {
			continue
		}
		if err := r.nodeModules(inner, shown+"/"+find.Printable(e.Name())+"/node_modules", depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (r *reader) npmPackage(dir, shown string, depth int) error {
	data, err := find.ReadFile(filepath.Join(dir, "package.json"), maxManifest)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		r.unread++
	default:
		name, version := NPMManifest(data)
		r.keep(lockfile.NPM, name, version, find.Printable(shown))
	}
	inner := filepath.Join(dir, "node_modules")
	if info, err := os.Lstat(inner); err == nil && info.IsDir() {
		return r.nodeModules(inner, shown+"/node_modules", depth+1)
	}
	return nil
}

func NPMManifest(data []byte) (name, version string) {
	var manifest struct {
		Name    any `json:"name"`
		Version any `json:"version"`
	}
	if json.Unmarshal(data, &manifest) != nil {
		return "", ""
	}
	name, _ = manifest.Name.(string)
	version, _ = manifest.Version.(string)
	return name, version
}

func (r *reader) keep(ecosystem, name, version, where string) {
	if !lockfile.PlainField(name) || !lockfile.PlainField(version) {
		r.unread++
		return
	}
	if len(r.packages) >= lockfile.MaxPackages {
		r.unread++
		return
	}
	r.packages = append(r.packages, lockfile.Package{Ecosystem: ecosystem, Name: name, Version: version, From: lockfile.Public, Where: where})
}

func (r *reader) python(dir, shown string) error {
	entries, err := r.list(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		var metadata string
		switch {
		case e.Type()&fs.ModeSymlink != 0:
			continue
		case e.IsDir() && strings.HasSuffix(name, ".dist-info"):
			metadata = filepath.Join(dir, name, "METADATA")
		case e.IsDir() && strings.HasSuffix(name, ".egg-info"):
			metadata = filepath.Join(dir, name, "PKG-INFO")
		case e.Type().IsRegular() && strings.HasSuffix(name, ".egg-info"):
			metadata = filepath.Join(dir, name)
		default:
			continue
		}
		data, err := find.ReadFile(metadata, maxManifest)
		if err != nil {
			r.unread++
			continue
		}
		pkgName, version := CoreMetadata(data)
		r.keep(lockfile.PyPI, pkgName, version, find.Printable(shown+"/"+name))
	}
	return nil
}

func CoreMetadata(data []byte) (name, version string) {
	var last *string
	for len(data) > 0 {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			if last != nil {
				*last += "\n" + string(line)
			}
			continue
		}
		key, value, found := bytes.Cut(line, []byte(":"))
		last = nil
		if !found {
			continue
		}
		switch strings.ToLower(string(key)) {
		case "name":
			name = strings.TrimSpace(string(value))
			last = &name
		case "version":
			version = strings.TrimSpace(string(value))
			last = &version
		}
	}
	return name, version
}

func reason(err error) error {
	var pathError *fs.PathError
	if errors.As(err, &pathError) {
		return pathError.Err
	}
	return err
}
