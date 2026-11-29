package refs

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"blackmere.dev/skim/find"
	"blackmere.dev/skim/lockfile"
)

type File struct {
	Path string

	Shown string

	Kind string
}

const (
	JS       = "js"
	HTML     = "html"
	Python   = "python"
	Notebook = "notebook"
	Shell    = "shell"
	Docker   = "docker"
	Make     = "make"
	CI       = "ci"
	Package  = "package.json"
	Deno     = "deno.json"
)

var (
	maxEntries = 200_000
	maxFile    = 4 << 20
	maxRefs    = 10_000
	maxShebang = 128
)

var ErrTooMany = errors.New("the folder holds more files, or goes deeper, than Skim walks for references")

var skippedDirs = map[string]bool{
	"node_modules":     true,
	"bower_components": true,
	"vendor":           true,
	"site-packages":    true,
	"__pycache__":      true,
}

var keptDotDirs = map[string]bool{
	".github":       true,
	".gitlab":       true,
	".circleci":     true,
	".buildkite":    true,
	".devcontainer": true,
}

func In(root string) (files []File, links []string, skipped int, err error) {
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
			if skippedDirs[name] || (strings.HasPrefix(name, ".") && !keptDotDirs[name]) {
				return filepath.SkipDir
			}
			if depth(root, path) > lockfile.MaxDepth {
				return ErrTooMany
			}
			return nil
		}
		rel := relative(root, path)
		kind := Kind(rel)
		if kind == "" && filepath.Ext(name) == "" && entry.Type().IsRegular() {
			kind = shebang(path)
		}
		if kind == "" {
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			links = append(links, shown(root, path))
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("%s: %w", shown(root, path), reason(err))
		}
		if info.Size() > int64(maxFile) {
			skipped++
			return nil
		}
		files = append(files, File{Path: path, Shown: shown(root, path), Kind: kind})
		return nil
	}
	if err := filepath.WalkDir(root, walk); err != nil {
		return nil, nil, 0, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Shown < files[j].Shown })
	sort.Strings(links)
	return files, links, skipped, nil
}

func MaxFile() int { return maxFile }

func Kind(path string) string {
	path = filepath.ToSlash(path)
	name := pathBase(path)
	lower := strings.ToLower(name)
	switch {
	case name == "package.json":
		return Package
	case name == "deno.json" || name == "deno.jsonc" || name == "import_map.json":
		return Deno
	case lower == "dockerfile" || lower == "containerfile" || strings.HasSuffix(lower, ".dockerfile") ||
		strings.HasPrefix(lower, "dockerfile.") || strings.HasPrefix(lower, "containerfile."):
		return Docker
	case name == "Makefile" || name == "makefile" || name == "GNUmakefile" || strings.HasSuffix(name, ".mk") ||
		name == "justfile" || name == "Justfile" || name == ".justfile":
		return Make
	case ci(path, name):
		return CI
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro":
		return JS
	case ".html", ".htm":
		return HTML
	case ".py", ".pyw":
		return Python
	case ".ipynb":
		return Notebook
	case ".sh", ".bash", ".zsh":
		return Shell
	}
	return ""
}

func ci(path, name string) bool {
	yaml := strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")
	switch {
	case yaml && (strings.HasPrefix(path, ".github/workflows/") || strings.Contains(path, "/.github/workflows/")):
		return true
	case yaml && (strings.HasPrefix(path, ".buildkite/") || strings.Contains(path, "/.buildkite/")):
		return true
	case name == ".gitlab-ci.yml" || name == "azure-pipelines.yml" || name == "bitbucket-pipelines.yml" ||
		name == "Taskfile.yml" || name == "Taskfile.yaml":
		return true
	case name == "config.yml" && (path == ".circleci/config.yml" || strings.HasSuffix(path, "/.circleci/config.yml")):
		return true
	case name == "devcontainer.json" && (path == ".devcontainer/devcontainer.json" || strings.HasSuffix(path, "/.devcontainer/devcontainer.json")):
		return true
	}
	return false
}

func shebang(path string) string {
	data, err := find.ReadPrefix(path, maxShebang)
	if err != nil || !bytes.HasPrefix(data, []byte("#!")) {
		return ""
	}
	line := data
	if i := bytes.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(strings.TrimPrefix(string(line), "#!"))
	if len(fields) == 0 {
		return ""
	}
	program := pathBase(fields[0])
	if program == "env" {
		for _, f := range fields[1:] {
			if !strings.HasPrefix(f, "-") {
				program = f
				break
			}
		}
	}
	switch program {
	case "sh", "bash", "zsh", "dash", "ash", "ksh":
		return Shell
	}
	return ""
}

var formats = map[string]string{
	HTML:     "HTML",
	Python:   "Python",
	Notebook: "Jupyter notebook",
	Shell:    "shell script",
	Docker:   "Dockerfile",
	Make:     "Makefile",
	CI:       "CI steps",
	Package:  "package.json scripts",
	Deno:     "Deno imports",
}

func Read(shown, kind string, data []byte) lockfile.Result {
	r := &reader{shown: shown}
	format := formats[kind]
	if kind == JS {
		format = "JavaScript"
		if ext := strings.ToLower(filepath.Ext(shown)); strings.HasPrefix(ext, ".ts") || strings.HasPrefix(ext, ".mts") || strings.HasPrefix(ext, ".cts") {
			format = "TypeScript"
		}
	}
	if len(data) <= maxFile {
		switch kind {
		case JS, HTML, Deno:
			r.lines(data, func(line string, n int) {
				r.specifiers(line, n)
				r.cdn(line, n)
			})
		case Python:
			r.pep723(data)
		case Notebook:
			r.notebook(data)
		case Shell, Make, CI:
			r.lines(data, func(line string, n int) {
				r.commands(line, n)
				r.cdn(line, n)
			})
		case Docker:
			r.dockerfile(data)
		case Package:
			r.scripts(data)
		}
	}
	return lockfile.Result{
		Packages:    lockfile.Finish(r.packages),
		NotRegistry: r.notRegistry,
		Unpinned:    r.unpinned,
		Format:      format,
	}
}

type reader struct {
	shown       string
	cell        int
	packages    []lockfile.Package
	notRegistry int
	unpinned    int
}

func (r *reader) full() bool {
	return len(r.packages)+r.notRegistry+r.unpinned >= maxRefs
}

func (r *reader) add(ecosystem, name, version string, from lockfile.From, registry string, line int) {
	if r.full() {
		return
	}
	if !lockfile.PlainField(name) || !lockfile.PlainField(version) || (registry != "" && !lockfile.PlainField(registry)) {
		r.unpinned++
		return
	}
	where := r.shown + ":" + strconv.Itoa(line)
	if r.cell > 0 {
		where = r.shown + " cell " + strconv.Itoa(r.cell)
		line = 0
	}
	r.packages = append(r.packages, lockfile.Package{
		Ecosystem: ecosystem, Name: name, Version: version, From: from, Registry: registry, Line: line, Where: where,
	})
}

func (r *reader) addUnpinned() {
	if !r.full() {
		r.unpinned++
	}
}

func (r *reader) addNotRegistry() {
	if !r.full() {
		r.notRegistry++
	}
}

func (r *reader) lines(data []byte, each func(line string, n int)) {
	n := 0
	for len(data) > 0 && !r.full() {
		n++
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		each(strings.TrimSuffix(string(line), "\r"), n)
	}
}

func relative(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(rel)
}

func shown(root, path string) string {
	return find.Printable(relative(root, path))
}

func depth(root, path string) int {
	return strings.Count(relative(root, path), "/") + 1
}

func pathBase(path string) string {
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}

func reason(err error) error {
	var pathError *fs.PathError
	if errors.As(err, &pathError) {
		return pathError.Err
	}
	return err
}
