package caches

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"blackmere.dev/skim/find"
	"blackmere.dev/skim/installed"
	"blackmere.dev/skim/lockfile"
)

func (r *reader) npm(root string) error {
	err := r.files(filepath.Join(root, "_cacache", "index-v5"), 3, func(path string, info fs.FileInfo) {
		data, err := find.ReadFile(path, maxIndex)
		if err != nil {
			r.unread++
			return
		}
		for _, line := range bytes.Split(data, []byte("\n")) {
			address, ms, ok := indexLine(line)
			if !ok {
				continue
			}
			name, version, ok := lockfile.TarballIdentity(address)
			if !ok {
				if strings.HasSuffix(strings.ToLower(address), ".tgz") {
					r.unread++
				}
				continue
			}
			from, registry := lockfile.RegistryOf(lockfile.NPM, address)
			if from == lockfile.NotRegistry {
				r.unread++
				continue
			}
			day := info.ModTime()
			if ms > 0 {
				day = time.UnixMilli(ms)
			}
			r.keep(lockfile.NPM, name, version, from, registry, day)
		}
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func indexLine(line []byte) (address string, ms int64, ok bool) {
	_, entry, found := bytes.Cut(line, []byte("\t"))
	if !found {
		return "", 0, false
	}
	var e struct {
		Key  string `json:"key"`
		Time int64  `json:"time"`
	}
	if json.Unmarshal(entry, &e) != nil {
		return "", 0, false
	}
	address, ok = strings.CutPrefix(e.Key, "make-fetch-happen:request-cache:")
	return address, e.Time, ok
}

func (r *reader) manifest(packageJSON, dir string, from lockfile.From, registry string) {
	data, err := find.ReadFile(packageJSON, maxManifest)
	if err != nil {
		r.unread++
		return
	}
	name, version := installed.NPMManifest(data)
	r.keep(lockfile.NPM, name, version, from, registry, modified(dir))
}

func (r *reader) yarnClassic(root string) error {
	versions, err := r.folders(root)
	if err != nil {
		return err
	}
	for _, v := range versions {
		if !strings.HasPrefix(v.Name(), "v") {
			continue
		}
		entries, err := r.folders(filepath.Join(root, v.Name()))
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), "npm-") {
				continue
			}
			dir := filepath.Join(root, v.Name(), e.Name())
			if err := r.packageFolders(filepath.Join(dir, "node_modules"), dir); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *reader) packageFolders(nodeModules, dir string) error {
	entries, err := r.folders(nodeModules)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		path := filepath.Join(nodeModules, e.Name())
		if !strings.HasPrefix(e.Name(), "@") {
			r.manifest(filepath.Join(path, "package.json"), dir, lockfile.Public, "")
			continue
		}
		scoped, err := r.folders(path)
		if err != nil {
			return err
		}
		for _, s := range scoped {
			r.manifest(filepath.Join(path, s.Name(), "package.json"), dir, lockfile.Public, "")
		}
	}
	return nil
}

func (r *reader) yarnBerry(root string) error {
	entries, err := r.list(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".zip") || !strings.Contains(e.Name(), "-npm-") {
			continue
		}
		path := filepath.Join(root, e.Name())
		data, err := zipMember(path, isPackageJSON)
		if err != nil {
			r.unread++
			continue
		}
		name, version := installed.NPMManifest(data)
		r.keep(lockfile.NPM, name, version, lockfile.Public, "", modified(path))
	}
	return nil
}

func isPackageJSON(name string) bool {
	parts := strings.Split(name, "/")
	switch {
	case len(parts) == 3:
		return parts[0] == "node_modules" && parts[2] == "package.json" && !strings.HasPrefix(parts[1], "@")
	case len(parts) == 4:
		return parts[0] == "node_modules" && strings.HasPrefix(parts[1], "@") && parts[3] == "package.json"
	}
	return false
}

func (r *reader) pnpm(root string) error {
	return r.files(root, 4, func(path string, info fs.FileInfo) {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		v3 := len(parts) == 4 && parts[1] == "files" && strings.HasSuffix(parts[3], "-index.json")
		v10 := len(parts) == 4 && parts[1] == "index" && strings.HasSuffix(parts[3], ".json")
		if !v3 && !v10 {
			return
		}
		data, err := find.ReadFile(path, maxIndex)
		if err != nil {
			r.unread++
			return
		}
		name, version := installed.NPMManifest(data)
		r.keep(lockfile.NPM, name, version, lockfile.Public, "", info.ModTime())
	})
}

var bunFolder = regexp.MustCompile(`^[^@/]+@[^@/]+@@@[0-9]+$`)

func (r *reader) bun(root string) error {
	entries, err := r.folders(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		path := filepath.Join(root, e.Name())
		switch {
		case bunFolder.MatchString(e.Name()):
			r.manifest(filepath.Join(path, "package.json"), path, lockfile.Public, "")
		case strings.HasPrefix(e.Name(), "@"):
			scoped, err := r.folders(path)
			if err != nil {
				return err
			}
			for _, s := range scoped {
				if bunFolder.MatchString(s.Name()) {
					dir := filepath.Join(path, s.Name())
					r.manifest(filepath.Join(dir, "package.json"), dir, lockfile.Public, "")
				}
			}
		}
	}
	return nil
}

func (r *reader) deno(root string) error {
	npm := filepath.Join(root, "npm")
	hosts, err := r.folders(npm)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, host := range hosts {
		from, registry := lockfile.Public, ""
		if host.Name() != "registry.npmjs.org" {
			from, registry = lockfile.OtherRegistry, host.Name()
		}
		names, err := r.folders(filepath.Join(npm, host.Name()))
		if err != nil {
			return err
		}
		for _, n := range names {
			dirs := []string{filepath.Join(npm, host.Name(), n.Name())}
			if strings.HasPrefix(n.Name(), "@") {
				scoped, err := r.folders(dirs[0])
				if err != nil {
					return err
				}
				dirs = dirs[:0]
				for _, s := range scoped {
					dirs = append(dirs, filepath.Join(npm, host.Name(), n.Name(), s.Name()))
				}
			}
			for _, dir := range dirs {
				versions, err := r.folders(dir)
				if err != nil {
					return err
				}
				for _, v := range versions {
					path := filepath.Join(dir, v.Name())
					r.manifest(filepath.Join(path, "package.json"), path, from, registry)
				}
			}
		}
	}
	return nil
}

func (r *reader) pip(root string) error {
	err := r.files(filepath.Join(root, "http-v2"), cacheDepth, func(path string, info fs.FileInfo) {
		if !strings.HasSuffix(path, ".body") {
			return
		}
		head, err := find.ReadPrefix(path, 4)
		if err != nil {
			r.unread++
			return
		}
		var data []byte
		switch {
		case bytes.HasPrefix(head, []byte("PK\x03\x04")):
			data, err = zipMember(path, isWheelMetadata)
		case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
			data, err = sdistPKGINFO(path)
			if errors.Is(err, errNotPackage) {
				return
			}
		default:
			return
		}
		if err != nil {
			r.unread++
			return
		}
		name, version := installed.CoreMetadata(data)
		r.keep(lockfile.PyPI, name, version, lockfile.Public, "", info.ModTime())
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	err = r.files(filepath.Join(root, "wheels"), cacheDepth, func(path string, info fs.FileInfo) {
		if name, version, ok := wheelName(filepath.Base(path)); ok {
			r.keep(lockfile.PyPI, name, version, lockfile.Public, "", info.ModTime())
		}
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func isWheelMetadata(name string) bool {
	dir, file, found := strings.Cut(name, "/")
	return found && file == "METADATA" && strings.HasSuffix(dir, ".dist-info")
}

func wheelName(file string) (name, version string, ok bool) {
	base, found := strings.CutSuffix(file, ".whl")
	if !found {
		return "", "", false
	}
	parts := strings.Split(base, "-")
	if len(parts) != 5 && len(parts) != 6 {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func (r *reader) uv(root string) error {
	archives, err := r.folders(filepath.Join(root, "archive-v0"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, a := range archives {
		dir := filepath.Join(root, "archive-v0", a.Name())
		entries, err := r.folders(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".dist-info") {
				continue
			}
			data, err := find.ReadFile(filepath.Join(dir, e.Name(), "METADATA"), maxManifest)
			if err != nil {
				r.unread++
				continue
			}
			name, version := installed.CoreMetadata(data)
			r.keep(lockfile.PyPI, name, version, lockfile.Public, "", modified(dir))
		}
	}
	return nil
}

var errNotPackage = errors.New("not a package")

func open(path string) (*os.File, int64, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	if !before.Mode().IsRegular() {
		return nil, 0, errors.New("it is a link or not a file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	after, err := f.Stat()
	if err != nil {
		return nil, 0, errors.Join(err, f.Close())
	}
	if !os.SameFile(before, after) {
		return nil, 0, errors.Join(errors.New("it changed while it was opened"), f.Close())
	}
	return f, after.Size(), nil
}

func zipMember(path string, match func(string) bool) (data []byte, err error) {
	f, size, err := open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); err == nil && closeErr != nil {
			data, err = nil, closeErr
		}
	}()
	if size > maxArchive {
		return nil, errors.New("the archive is larger than Skim reads")
	}
	z, err := zip.NewReader(f, size)
	if err != nil {
		return nil, err
	}
	if len(z.File) > maxMembers {
		return nil, errors.New("the archive holds more members than Skim reads")
	}
	for _, member := range z.File {
		if !match(member.Name) {
			continue
		}
		rc, err := member.Open()
		if err != nil {
			return nil, err
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, int64(maxManifest)+1))
		if err := errors.Join(readErr, rc.Close()); err != nil {
			return nil, err
		}
		if len(data) > maxManifest {
			return nil, errors.New("its manifest is larger than Skim reads")
		}
		return data, nil
	}
	return nil, errors.New("it holds no manifest")
}

func sdistPKGINFO(path string) (data []byte, err error) {
	f, _, err := open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); err == nil && closeErr != nil {
			data, err = nil, closeErr
		}
	}()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, errNotPackage
	}
	t := tar.NewReader(io.LimitReader(gz, maxExpanded))
	for {
		header, err := t.Next()
		if err != nil {
			return nil, errNotPackage
		}
		parts := strings.Split(strings.TrimPrefix(header.Name, "./"), "/")
		if len(parts) != 2 || parts[1] != "PKG-INFO" || header.Typeflag != tar.TypeReg {
			continue
		}
		if header.Size > int64(maxManifest) {
			return nil, errors.New("its PKG-INFO is larger than Skim reads")
		}
		data, err := io.ReadAll(io.LimitReader(t, int64(maxManifest)+1))
		if err != nil {
			return nil, err
		}
		return data, nil
	}
}
