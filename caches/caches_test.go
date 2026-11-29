package caches

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/machine"
)

var day = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

func copied(t *testing.T, sample string) string {
	t.Helper()
	to := filepath.Join(t.TempDir(), "cache")
	from := filepath.Join("testdata", sample)
	var dirs []string
	err := filepath.WalkDir(from, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		if entry.IsDir() {
			dirs = append(dirs, target)
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.WriteFile(target, data, 0o644); err != nil {
			return err
		}
		return os.Chtimes(target, day, day)
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chtimes(dirs[i], day, day); err != nil {
			t.Fatal(err)
		}
	}
	return to
}

func described(packages []lockfile.Package) []string {
	var out []string
	for _, p := range packages {
		s := fmt.Sprintf("%s %s@%s %s", p.Ecosystem, p.Name, p.Version, p.Where)
		if p.Registry != "" {
			s += " from " + p.Registry
		}
		out = append(out, s)
	}
	return out
}

func TestRead(t *testing.T) {
	npm := func(when string) []string {
		return []string{
			"npm @types/node@20.11.30 downloaded " + when,
			"npm left-pad@1.3.0 downloaded " + when,
			"npm ms@2.1.3 downloaded " + when,
			"npm undici-types@5.26.5 downloaded " + when,
		}
	}
	cases := []struct {
		sample string
		kind   kind
		want   []string
	}{
		{"npm/.npm", npmCache, npm("2026-11-29")},
		{"yarn1/yarn", yarnClassic, npm("2026-11-01")},
		{"yarn4/berry/cache", yarnBerry, []string{"npm left-pad@1.3.0 downloaded 2026-11-01", "npm ms@2.1.3 downloaded 2026-11-01"}},
		{"pnpm9/store", pnpmStore, npm("2026-11-01")},
		{"pnpm10/store", pnpmStore, npm("2026-11-01")},
		{"bun/cache", bunCache, npm("2026-11-01")},
		{"deno/deno", denoCache, []string{"npm left-pad@1.3.0 downloaded 2026-11-01", "npm ms@2.1.3 downloaded 2026-11-01"}},

		{"pip/pip", pipCache, []string{"pypi idna@3.6 downloaded 2026-11-01", "pypi six@1.16.0 downloaded 2026-11-01"}},
		{"uv/uv", uvCache, []string{"pypi idna@3.6 downloaded 2026-11-01", "pypi six@1.16.0 downloaded 2026-11-01"}},
	}
	for _, c := range cases {
		t.Run(c.sample, func(t *testing.T) {
			got, err := Read(Cache{Path: copied(t, c.sample), What: whats[c.kind], kind: c.kind})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(described(got.Packages), c.want) {
				t.Errorf("\n got %q\nwant %q", described(got.Packages), c.want)
			}
			if got.Unread != 0 || got.Format != whats[c.kind] {
				t.Errorf("unread %d, format %q", got.Unread, got.Format)
			}
		})
	}
}

func TestPipSourceDistribution(t *testing.T) {
	dir := copied(t, "pip/pip")
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || strings.HasSuffix(path, "six-sdist.body") {
			return err
		}
		return os.Remove(path)
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Read(Cache{Path: dir, kind: pipCache})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"pypi six@1.16.0 downloaded 2026-11-01"}; !reflect.DeepEqual(described(got.Packages), want) {
		t.Errorf("got %q", described(got.Packages))
	}
}

func TestNPMIndex(t *testing.T) {
	root := t.TempDir()
	bucket := filepath.Join(root, "_cacache", "index-v5", "aa", "bb")
	if err := os.MkdirAll(bucket, 0o755); err != nil {
		t.Fatal(err)
	}
	line := func(key string, ms int64) string {
		entry, err := json.Marshal(map[string]any{"key": key, "time": ms})
		if err != nil {
			t.Fatal(err)
		}
		return "0000\t" + string(entry) + "\n"
	}
	early := time.Date(2022, 3, 16, 10, 0, 0, 0, time.UTC).UnixMilli()
	late := time.Date(2024, 1, 2, 10, 0, 0, 0, time.UTC).UnixMilli()
	index := line("make-fetch-happen:request-cache:https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz", late) +
		line("make-fetch-happen:request-cache:https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz", early) +
		line("make-fetch-happen:request-cache:https://registry.npmjs.org/node-ipc", early) +
		line("make-fetch-happen:request-cache:https://npm.example.com/@company/x/-/x-2.0.0.tgz", early) +
		line("make-fetch-happen:request-cache:https://registry.npmjs.org/a\u001bb/-/a\u001bb-1.0.0.tgz", early) +
		line("make-fetch-happen:request-cache:https://reg\u001bistry.example.com/x/-/x-1.0.0.tgz", early) +
		line("pacote:something-else", early) +
		"0000\t{\"key\":\"make-fetch-happen:request-cache:https://registry.npmjs.org/torn/-/torn-1.0.0.tgz\",\"ti\n" +
		"no tab on this line\n" +
		"0000\t" + strings.Repeat("x", 2<<20) + "\n"
	if err := os.WriteFile(filepath.Join(bucket, "cc"), []byte(index), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Read(Cache{Path: root, kind: npmCache})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"npm @company/x@2.0.0 downloaded 2022-03-16 from npm.example.com",
		"npm node-ipc@10.1.1 downloaded 2022-03-16",
	}
	if !reflect.DeepEqual(described(got.Packages), want) {
		t.Errorf("\n got %q\nwant %q", described(got.Packages), want)
	}
	if got.Unread != 2 {
		t.Errorf("unread %d, want 2 (a name with a control character, a host with one)", got.Unread)
	}
}

func writeZip(t *testing.T, path string, members map[string]string) {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, content := range members {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestArchives(t *testing.T) {
	berry := t.TempDir()
	writeZip(t, filepath.Join(berry, "good-npm-1.0.0-aa-10c0.zip"), map[string]string{
		"node_modules/good/package.json":        `{"name":"good","version":"1.0.0"}`,
		"node_modules/good/lib/package.json":    `{"name":"other","version":"9.9.9"}`,
		"node_modules/good/node_modules/x/a.js": "",
	})
	writeZip(t, filepath.Join(berry, "@s-scoped-npm-2.0.0-bb-10c0.zip"), map[string]string{
		"node_modules/@s/scoped/package.json": `{"name":"@s/scoped","version":"2.0.0"}`,
	})
	writeZip(t, filepath.Join(berry, "big-npm-1.0.0-cc-10c0.zip"), map[string]string{
		"node_modules/big/package.json": `{"name":"big","x":"` + strings.Repeat("a", maxManifest) + `"}`,
	})
	writeZip(t, filepath.Join(berry, "none-npm-1.0.0-dd-10c0.zip"), map[string]string{"README": ""})
	if err := os.WriteFile(filepath.Join(berry, "fake-npm-1.0.0-ee-10c0.zip"), []byte("PK not a zip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(berry, "good-npm-1.0.0-aa-10c0.zip"), filepath.Join(berry, "link-npm-1.0.0-ff-10c0.zip")); err != nil {
		t.Fatal(err)
	}
	many := map[string]string{"node_modules/many/package.json": `{"name":"many","version":"1.0.0"}`}
	for i := range 20 {
		many[fmt.Sprintf("f%d", i)] = ""
	}
	writeZip(t, filepath.Join(berry, "many-npm-1.0.0-gg-10c0.zip"), many)
	saved := maxMembers
	maxMembers = 10
	got, err := Read(Cache{Path: berry, kind: yarnBerry})
	maxMembers = saved
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"npm @s/scoped@2.0.0", "npm good@1.0.0"}
	var names []string
	for _, p := range got.Packages {
		names = append(names, p.Ecosystem+" "+p.Name+"@"+p.Version)
	}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("kept %q, want %q", names, want)
	}
	if got.Unread != 4 {
		t.Errorf("unread %d, want 4 (big, none, fake, many)", got.Unread)
	}

	pip := filepath.Join(t.TempDir(), "http-v2", "a")
	if err := os.MkdirAll(pip, 0o755); err != nil {
		t.Fatal(err)
	}
	sdist := func(name string, files map[string][]byte, order []string) {
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		tw := tar.NewWriter(gz)
		for _, f := range order {
			if err := tw.WriteHeader(&tar.Header{Name: f, Mode: 0o644, Size: int64(len(files[f])), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(files[f]); err != nil {
				t.Fatal(err)
			}
		}
		if err := errors.Join(tw.Close(), gz.Close()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pip, name), b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pkgInfo := []byte("Name: deep\nVersion: 1.0\n")
	sdist("bomb.body", map[string][]byte{"x-1.0/big": make([]byte, maxExpanded+1), "x-1.0/PKG-INFO": pkgInfo}, []string{"x-1.0/big", "x-1.0/PKG-INFO"})
	sdist("deep.body", map[string][]byte{"x-1.0/sub/PKG-INFO": pkgInfo}, []string{"x-1.0/sub/PKG-INFO"})
	sdist("ok.body", map[string][]byte{"ok-2.0/PKG-INFO": []byte("Name: ok\nVersion: 2.0\n")}, []string{"ok-2.0/PKG-INFO"})
	if err := os.WriteFile(filepath.Join(pip, "text.body"), []byte("<html>index</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err = Read(Cache{Path: filepath.Dir(filepath.Dir(pip)), kind: pipCache})
	if err != nil {
		t.Fatal(err)
	}
	names = names[:0]
	for _, p := range got.Packages {
		names = append(names, p.Name+"@"+p.Version)
	}
	if !reflect.DeepEqual(names, []string{"ok@2.0"}) || got.Unread != 0 {
		t.Errorf("kept %q, unread %d; want ok@2.0 only, 0 unread", names, got.Unread)
	}
}

func TestLimitsAndLinks(t *testing.T) {
	real := copied(t, "bun/cache")
	link := filepath.Join(t.TempDir(), "cache")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(Cache{Path: link, kind: bunCache}); err == nil {
		t.Error("a cache that is a link was read")
	}
	inner := filepath.Join(real, "linked@1.0.0@@@1")
	if err := os.Symlink(filepath.Join(real, "ms@2.1.3@@@1"), inner); err != nil {
		t.Fatal(err)
	}
	got, err := Read(Cache{Path: real, kind: bunCache})
	if err != nil || len(got.Packages) != 4 || got.Unread != 0 {
		t.Errorf("a link inside a cache: %v, %d packages, %d unread", err, len(got.Packages), got.Unread)
	}
	saved := maxEntries
	maxEntries = 3
	defer func() { maxEntries = saved }()
	if _, err := Read(Cache{Path: copied(t, "pnpm9/store"), kind: pnpmStore}); !errors.Is(err, lockfile.ErrTooLarge) {
		t.Errorf("over the entry limit: %v", err)
	}
}

func TestWheelName(t *testing.T) {
	for file, want := range map[string]string{
		"six-1.16.0-py2.py3-none-any.whl":                    "six 1.16.0",
		"my_pkg-2.0-1-cp312-cp312-manylinux_2_17_x86_64.whl": "my_pkg 2.0",
		"not-a-wheel.whl":   "",
		"six-1.16.0.tar.gz": "",
	} {
		name, version, ok := wheelName(file)
		got := ""
		if ok {
			got = name + " " + version
		}
		if got != want {
			t.Errorf("wheelName(%q) = %q, want %q", file, got, want)
		}
	}
}

func TestOnMachine(t *testing.T) {
	home := t.TempDir()
	sys := t.TempDir()
	for _, dir := range []string{
		".npm", ".cache/yarn", ".yarn/berry/cache", ".local/share/pnpm/store", ".bun/install/cache",
		".cache/deno", ".cache/pip", ".cache/uv", "Library/Caches/Yarn", "Library/pnpm/store",
		"Library/Caches/deno", "Library/Caches/pip", "AppData/Local/npm-cache", "AppData/Local/Yarn/Cache",
		"AppData/Local/Yarn/Berry/cache", "AppData/Local/pnpm/store", "AppData/Local/deno",
		"AppData/Local/pip/Cache", "AppData/Local/uv/cache", "elsewhere/pip",
	} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(sys, "usr/local/share/.cache/yarn"), 0o755); err != nil {
		t.Fatal(err)
	}
	list := func(goos string, env map[string]string) []string {
		var out []string
		for _, c := range OnMachine(machine.Env{Home: home, Getenv: func(k string) string { return env[k] }, GOOS: goos, Root: sys}) {
			rel, err := filepath.Rel(sys, c.Path)
			if err == nil && !strings.HasPrefix(rel, "..") {
				out = append(out, c.What+" /"+filepath.ToSlash(rel))
				continue
			}
			out = append(out, c.What+" "+c.Shown)
		}
		return out
	}
	linux := []string{
		"npm's cache ~/.npm", "yarn's cache ~/.cache/yarn", "yarn's cache /usr/local/share/.cache/yarn",
		"yarn's cache ~/.yarn/berry/cache", "pnpm's store ~/.local/share/pnpm/store", "bun's cache ~/.bun/install/cache",
		"Deno's cache ~/.cache/deno", "pip's cache ~/.cache/pip", "uv's cache ~/.cache/uv",
	}
	if got := list("linux", nil); !reflect.DeepEqual(got, linux) {
		t.Errorf("linux\n got %q\nwant %q", got, linux)
	}
	darwin := []string{
		"npm's cache ~/.npm", "yarn's cache ~/Library/Caches/Yarn", "yarn's cache ~/.yarn/berry/cache",
		"pnpm's store ~/Library/pnpm/store", "bun's cache ~/.bun/install/cache", "Deno's cache ~/Library/Caches/deno",
		"pip's cache ~/Library/Caches/pip", "uv's cache ~/.cache/uv",
	}
	if got := list("darwin", nil); !reflect.DeepEqual(got, darwin) {
		t.Errorf("darwin\n got %q\nwant %q", got, darwin)
	}
	windows := []string{
		"npm's cache ~/AppData/Local/npm-cache", "yarn's cache ~/AppData/Local/Yarn/Cache",
		"yarn's cache ~/AppData/Local/Yarn/Berry/cache", "pnpm's store ~/AppData/Local/pnpm/store",
		"bun's cache ~/.bun/install/cache", "Deno's cache ~/AppData/Local/deno", "pip's cache ~/AppData/Local/pip/Cache",
		"uv's cache ~/AppData/Local/uv/cache",
	}
	if got := list("windows", map[string]string{"LOCALAPPDATA": filepath.Join(home, "AppData", "Local")}); !reflect.DeepEqual(got, windows) {
		t.Errorf("windows\n got %q\nwant %q", got, windows)
	}
	moved := list("linux", map[string]string{"PIP_CACHE_DIR": filepath.Join(home, "elsewhere", "pip")})
	if !contains(moved, "pip's cache ~/elsewhere/pip") || contains(moved, "pip's cache ~/.cache/pip") {
		t.Errorf("PIP_CACHE_DIR: %q", moved)
	}

	project := t.TempDir()
	for _, dir := range []string{".yarn/cache", "packages/app/.yarn/cache", "web/.yarn/cache", "node_modules/.pnpm-store", "node_modules/x/.yarn/cache"} {
		if err := os.MkdirAll(filepath.Join(project, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(project, "web"), filepath.Join(project, "linked")); err != nil {
		t.Fatal(err)
	}
	caches, err := InProject(project, "proj")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range caches {
		got = append(got, c.What+" "+c.Shown)
	}
	want := []string{"yarn's cache proj/.yarn/cache", "pnpm's store proj/node_modules/.pnpm-store", "yarn's cache proj/web/.yarn/cache"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("in a project\n got %q\nwant %q", got, want)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
