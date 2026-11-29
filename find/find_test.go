package find

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"blackmere.dev/skim/lockfile"
)

func tree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(path, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFormatOf(t *testing.T) {
	cases := map[string]string{
		"package-lock.json":       NPMLock,
		"npm-shrinkwrap.json":     NPMLock,
		"pnpm-lock.yaml":          PnpmLock,
		"yarn.lock":               YarnLock,
		"requirements.txt":        Requirements,
		"requirements-dev.txt":    Requirements,
		"requirements_test.txt":   Requirements,
		"package.json":            "",
		"Package-Lock.json":       "",
		"pnpm-lock.yml":           "",
		"requirements.in":         "",
		"requirements.txt.bak":    "",
		"my-requirements.txt":     "",
		"notes.txt":               "",
		"":                        "",
		"yarn.lock\x00.txt":       "",
		"requirements-\x1b[2J.md": "",
	}
	for name, want := range cases {
		if got := FormatOf(name); got != want {
			t.Errorf("FormatOf(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestFormatOfNamed(t *testing.T) {
	cases := map[string]string{
		"package-lock.json":    NPMLock,
		"pnpm-lock.yaml":       PnpmLock,
		"yarn.lock":            YarnLock,
		"requirements.txt":     Requirements,
		"requirements-dev.txt": Requirements,

		"deps.txt":             Requirements,
		"dev-requirements.txt": Requirements,
		"notes.txt":            Requirements,
		"package.json":         "",
		"notes.md":             "",
		"requirements.txt.bak": "",
		"Package-Lock.json":    "",
		"":                     "",
	}
	for name, want := range cases {
		if got := FormatOfNamed(name); got != want {
			t.Errorf("FormatOfNamed(%q) = %q, want %q", name, got, want)
		}
	}
	if got, want := NotALockfile("notes.md").Error(), "notes.md is not a lockfile Skim reads (package-lock.json, pnpm-lock.yaml, yarn.lock, requirements.txt)"; got != want {
		t.Errorf("NotALockfile: %q, want %q", got, want)
	}
}

func TestInFindsEveryLockfileOfATreeAndNothingInstalled(t *testing.T) {
	root := t.TempDir()
	tree(t, root, map[string]string{
		"package-lock.json":                  "{}",
		"apps/web/pnpm-lock.yaml":            "",
		"apps/api/yarn.lock":                 "",
		"services/ml/requirements.txt":       "",
		"services/ml/requirements-dev.txt":   "",
		"services/ml/requirements/prod.txt":  "",
		"services/ml/requirements/README.md": "",
		"services/ml/notes.txt":              "",
		"packages/ui/package.json":           "{}",

		"node_modules/express/package-lock.json": "{}",
		"apps/web/node_modules/a/yarn.lock":      "",
		"services/ml/.venv/lib/requirements.txt": "",
		"services/ml/venv/requirements.txt":      "",
		".git/modules/x/package-lock.json":       "{}",
		".yarn/cache/yarn.lock":                  "",
		"lib/site-packages/pkg/requirements.txt": "",
		"empty/":                                 "",
	})
	files, links, err := In(root)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range files {
		got = append(got, f.Shown+" "+f.Format)
		if f.Path != filepath.Join(root, filepath.FromSlash(f.Shown)) {
			t.Errorf("%s: path %s", f.Shown, f.Path)
		}
	}
	want := []string{
		"apps/api/yarn.lock yarnlock",
		"apps/web/pnpm-lock.yaml pnpmlock",
		"package-lock.json npmlock",
		"services/ml/requirements-dev.txt requirements",
		"services/ml/requirements.txt requirements",
		"services/ml/requirements/prod.txt requirements",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("found\n %s\nwant\n %s", strings.Join(got, "\n "), strings.Join(want, "\n "))
	}
	if len(links) != 0 {
		t.Errorf("links: %v", links)
	}
}

func TestInFollowsNoLink(t *testing.T) {
	outside := t.TempDir()
	tree(t, outside, map[string]string{"secret.txt": "password==hunter2\n", "project/yarn.lock": ""})
	root := t.TempDir()
	tree(t, root, map[string]string{"real/package-lock.json": "{}"})

	for link, target := range map[string]string{
		"requirements.txt": filepath.Join(outside, "secret.txt"),
		"vendored":         filepath.Join(outside, "project"),
		"real/loop":        root,
	} {
		if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(link))); err != nil {
			t.Fatal(err)
		}
	}
	files, links, err := In(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Shown != "real/package-lock.json" {
		t.Errorf("found %+v, want only real/package-lock.json", files)
	}

	if !reflect.DeepEqual(links, []string{"requirements.txt"}) {
		t.Errorf("links %v, want [requirements.txt]", links)
	}

	if _, err := One(filepath.Join(root, "requirements.txt")); err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Errorf("One on a link: %v", err)
	}
	if data, err := Read(File{Path: filepath.Join(root, "requirements.txt"), Shown: "requirements.txt"}); err == nil {
		t.Errorf("Read followed a link and got %q", data)
	}
}

func TestInStopsAtItsLimits(t *testing.T) {
	root := t.TempDir()
	deep := root
	for range maxDepth + 2 {
		deep = filepath.Join(deep, "d")
	}
	tree(t, deep, map[string]string{"yarn.lock": ""})
	if _, _, err := In(root); !errors.Is(err, ErrTooMany) {
		t.Errorf("a tree deeper than the limit: %v, want ErrTooMany", err)
	}

	if os.Getuid() == 0 {
		t.Skip("the rest needs a user the system can refuse; this one is root")
	}
	root = t.TempDir()
	tree(t, root, map[string]string{"closed/yarn.lock": "", "open/yarn.lock": ""})
	if err := os.Chmod(filepath.Join(root, "closed"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(filepath.Join(root, "closed"), 0o755); err != nil {
			t.Error(err)
		}
	})
	if _, _, err := In(root); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Errorf("a folder that cannot be read: %v", err)
	}
}

func TestOne(t *testing.T) {
	root := t.TempDir()
	tree(t, root, map[string]string{"pnpm-lock.yaml": "", "deps/prod.txt": "", "package.json": "{}", "folder/": ""})

	for name, format := range map[string]string{"pnpm-lock.yaml": PnpmLock, "deps/prod.txt": Requirements} {
		f, err := One(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil || f.Format != format {
			t.Errorf("One(%s) = %+v, %v; want format %s", name, f, err, format)
		}
	}
	for name, why := range map[string]string{"package.json": "not a lockfile Skim reads", "folder": "is not a file", "absent.lock": "no such file"} {
		_, err := One(filepath.Join(root, name))
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("One(%s): %v, want it to say %q", name, err, why)
		}
	}
}

func TestReadTakesNoMoreThanALockfileCanBe(t *testing.T) {
	root := t.TempDir()
	tree(t, root, map[string]string{"yarn.lock": "# yarn lockfile v1\n"})
	path := filepath.Join(root, "yarn.lock")
	data, err := Read(File{Path: path, Shown: "yarn.lock"})
	if err != nil || string(data) != "# yarn lockfile v1\n" {
		t.Fatalf("Read: %q, %v", data, err)
	}

	if err := os.Truncate(path, lockfile.MaxFile+1); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(File{Path: path, Shown: "yarn.lock"}); !errors.Is(err, lockfile.ErrTooLarge) {
		t.Errorf("a file over the limit: %v, want ErrTooLarge", err)
	}
	if _, err := Read(File{Path: root, Shown: "a folder"}); err == nil {
		t.Error("a folder was read as a file")
	}
	if _, err := Read(File{Path: filepath.Join(root, "absent"), Shown: "absent"}); err == nil || strings.Contains(err.Error(), root) {
		t.Errorf("a file that is not there: %v (the error names it once, without its whole path)", err)
	}
}

func TestPrintable(t *testing.T) {
	cases := map[string]string{
		"apps/web/pnpm-lock.yaml":      "apps/web/pnpm-lock.yaml",
		"naïve/ünïcode/yarn.lock":      "naïve/ünïcode/yarn.lock",
		"a\x1b[2J\x1b[31mb/yarn.lock":  "a?[2J?[31mb/yarn.lock",
		"line\nbreak\r/yarn.lock":      "line?break?/yarn.lock",
		"nul\x00/tab\t/yarn.lock":      "nul?/tab?/yarn.lock",
		"csi\u009b31m/yarn.lock":       "csi?31m/yarn.lock",
		"right\u202eto-left/yarn.lock": "right?to-left/yarn.lock",
		"zero\u200bwidth/yarn.lock":    "zero?width/yarn.lock",
		"bad\xffbyte/yarn.lock":        "bad?byte/yarn.lock",
	}
	for in, want := range cases {
		if got := Printable(in); got != want {
			t.Errorf("Printable(%q) = %q, want %q", in, got, want)
		}
	}
}
