package installed

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/machine"
)

func described(packages []lockfile.Package) []string {
	var out []string
	for _, p := range packages {
		out = append(out, fmt.Sprintf("%s %s@%s @ %s", p.Ecosystem, p.Name, p.Version, p.Where))
	}
	return out
}

func TestInProject(t *testing.T) {
	trees, links, err := InProject("testdata")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tree := range trees {
		got = append(got, tree.Shown+" "+tree.Kind)
	}
	want := []string{
		"bun/node_modules node_modules",
		"debian/dist-packages Python environment",
		"eggs Python environment",
		"npm/node_modules node_modules",
		"pnpm/node_modules node_modules",
		"python/home/.local/lib/python3.13/site-packages Python environment",
		"python/pep582/__pypackages__/3.13/lib Python environment",
		"python/project/.venv/lib/python3.13/site-packages Python environment",
		"python/project/vendored Python environment",
		"yarn1/node_modules node_modules",
		"yarn4/node_modules node_modules",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("trees\n got %q\nwant %q", got, want)
	}
	if len(links) != 0 {
		t.Errorf("links %q", links)
	}
}

func TestInProjectSkipsGit(t *testing.T) {
	root := tree(t, map[string]string{
		".git/node_modules/x/package.json":         `{"name":"x","version":"1.0.0"}`,
		".git/stash/six-1.16.0.dist-info/METADATA": "Name: six\nVersion: 1.16.0\n",
		"app/node_modules/y/package.json":          `{"name":"y","version":"1.0.0"}`,
	})
	trees, _, err := InProject(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(trees) != 1 || trees[0].Shown != "app/node_modules" {
		t.Errorf("trees %+v, want app/node_modules only", trees)
	}
}

func TestRead(t *testing.T) {
	nested := func(tool string) []string {
		return []string{
			"npm debug@2.6.9 @ " + tool + "/node_modules/debug",
			"npm left-pad@1.3.0 @ " + tool + "/node_modules/left-pad",
			"npm ms@2.0.0 @ " + tool + "/node_modules/debug/node_modules/ms",
			"npm ms@2.1.3 @ " + tool + "/node_modules/ms",
		}
	}
	cases := []struct {
		path, kind string
		want       []string
	}{
		{"npm/node_modules", NodeModules, []string{
			"npm @types/node@20.11.30 @ npm/node_modules/@types/node",
			"npm debug@2.6.9 @ npm/node_modules/debug",
			"npm left-pad@1.3.0 @ npm/node_modules/left-pad",
			"npm lodash@4.17.21 @ npm/node_modules/my-alias",
			"npm ms@2.0.0 @ npm/node_modules/debug/node_modules/ms",
			"npm ms@2.1.3 @ npm/node_modules/ms",
			"npm undici-types@5.26.5 @ npm/node_modules/undici-types",
		}},
		{"pnpm/node_modules", NodeModules, []string{
			"npm debug@2.6.9 @ pnpm/node_modules/.pnpm/debug@2.6.9/node_modules/debug",
			"npm left-pad@1.3.0 @ pnpm/node_modules/.pnpm/left-pad@1.3.0/node_modules/left-pad",
			"npm ms@2.0.0 @ pnpm/node_modules/.pnpm/ms@2.0.0/node_modules/ms",
			"npm ms@2.1.3 @ pnpm/node_modules/.pnpm/ms@2.1.3/node_modules/ms",
		}},
		{"yarn1/node_modules", NodeModules, nested("yarn1")},
		{"yarn4/node_modules", NodeModules, nested("yarn4")},
		{"bun/node_modules", NodeModules, nested("bun")},
		{"python/project/.venv/lib/python3.13/site-packages", PythonEnv, []string{
			"pypi click@8.1.7 @ python/project/.venv/lib/python3.13/site-packages/click-8.1.7.dist-info",
			"pypi idna@3.6 @ python/project/.venv/lib/python3.13/site-packages/idna-3.6.dist-info",
			"pypi pip@26.2.2 @ python/project/.venv/lib/python3.13/site-packages/pip-26.2.2.dist-info",
			"pypi six@1.16.0 @ python/project/.venv/lib/python3.13/site-packages/six-1.16.0.dist-info",
		}},
		{"python/project/vendored", PythonEnv, []string{"pypi six@1.16.0 @ python/project/vendored/six-1.16.0.dist-info"}},
		{"debian/dist-packages", PythonEnv, []string{
			"pypi PyYAML@6.0.2 @ debian/dist-packages/PyYAML-6.0.2.dist-info",
			"pypi idna@3.10 @ debian/dist-packages/idna-3.10.dist-info",
			"pypi six@1.17.0 @ debian/dist-packages/six-1.17.0.dist-info",
		}},
		{"eggs", PythonEnv, []string{
			"pypi flat@2.0 @ eggs/flat-2.0.egg-info",
			"pypi oldpkg@1.0 @ eggs/oldpkg-1.0.egg-info",
		}},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			got, err := Read(Tree{Path: filepath.Join("testdata", c.path), Shown: c.path, Kind: c.kind})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(described(got.Packages), c.want) {
				t.Errorf("\n got %q\nwant %q", described(got.Packages), c.want)
			}
			if got.Unread != 0 || got.Format != c.kind {
				t.Errorf("unread %d, format %q", got.Unread, got.Format)
			}
		})
	}
}

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for path, content := range files {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if target, ok := strings.CutPrefix(content, "->"); ok {
			if err := os.Symlink(filepath.Join(root, target), full); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestHostile(t *testing.T) {
	root := tree(t, map[string]string{
		"outside/secret/package.json":             `{"name":"secret","version":"1.0.0"}`,
		"node_modules/good/package.json":          `{"name":"good","version":"1.0.0"}`,
		"node_modules/linked":                     "->outside/secret",
		"node_modules/@scope/linked":              "->outside/secret",
		"node_modules/big/package.json":           `{"name":"big","version":"1.0.0","x":"` + strings.Repeat("a", maxManifest) + `"}`,
		"node_modules/control/package.json":       "{\"name\":\"con\\u001btrol\",\"version\":\"1.0.0\"}",
		"node_modules/number/package.json":        `{"name":5,"version":"1.0.0"}`,
		"node_modules/broken/package.json":        `{"name":`,
		"node_modules/manifest-link/package.json": "->outside/secret/package.json",
		"node_modules/no-manifest/index.js":       "",
		"node_modules/.bin/tool":                  "",
		"node_modules/.cache/x/package.json":      `{"name":"cache","version":"1.0.0"}`,
	})
	got, err := Read(Tree{Path: filepath.Join(root, "node_modules"), Shown: "node_modules", Kind: NodeModules})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"npm good@1.0.0 @ node_modules/good"}; !reflect.DeepEqual(described(got.Packages), want) {
		t.Errorf("kept %q", described(got.Packages))
	}
	if got.Unread != 5 {
		t.Errorf("unread %d, want 5 (big, control, number, broken, manifest-link)", got.Unread)
	}

	if _, err := Read(Tree{Path: filepath.Join(root, "node_modules", "linked"), Kind: NodeModules}); err == nil {
		t.Error("a tree that is a link was read")
	}

	py := tree(t, map[string]string{
		"site/ok-1.0.dist-info/METADATA":        "Name: ok\nVersion: 1.0\n",
		"site/noversion-1.0.dist-info/METADATA": "Name: noversion\n",
		"site/control-1.0.dist-info/METADATA":   "Name: con\x1btrol\nVersion: 1.0\n",
		"site/folded-1.0.dist-info/METADATA":    "Name: fol\n ded\nVersion: 1.0\n",
		"site/crlf-1.0.dist-info/METADATA":      "Name: crlf\r\nVersion: 2.0\r\n\r\n",
		"site/nometa-1.0.dist-info/RECORD":      "",
		"site/linked-1.0.dist-info":             "->elsewhere",
		"elsewhere/METADATA":                    "Name: linked\nVersion: 1.0\n",
	})
	got, err = Read(Tree{Path: filepath.Join(py, "site"), Shown: "site", Kind: PythonEnv})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pypi crlf@2.0 @ site/crlf-1.0.dist-info", "pypi ok@1.0 @ site/ok-1.0.dist-info"}
	if !reflect.DeepEqual(described(got.Packages), want) {
		t.Errorf("kept %q", described(got.Packages))
	}
	if got.Unread != 4 {
		t.Errorf("unread %d, want 4 (noversion, control, folded, nometa)", got.Unread)
	}
}

func TestLimits(t *testing.T) {
	deep := t.TempDir()
	dir := filepath.Join(deep, "node_modules")
	for range lockfile.MaxDepth + 2 {
		dir = filepath.Join(dir, "a", "node_modules")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for d := filepath.Join(deep, "node_modules", "a"); strings.HasPrefix(dir, d); d = filepath.Join(d, "node_modules", "a") {
		if err := os.WriteFile(filepath.Join(d, "package.json"), []byte(`{"name":"a","version":"1.0.0"}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Read(Tree{Path: filepath.Join(deep, "node_modules"), Kind: NodeModules}); !errors.Is(err, lockfile.ErrTooLarge) {
		t.Errorf("nesting over MaxDepth: %v", err)
	}
	if _, _, err := InProject(deep); err != nil {
		t.Errorf("finding the tree itself is not deep: %v", err)
	}

	many := tree(t, map[string]string{"node_modules/a/package.json": "{}", "node_modules/b/package.json": "{}", "node_modules/c/package.json": "{}"})
	saved := maxEntries
	maxEntries = 2
	defer func() { maxEntries = saved }()
	if _, err := Read(Tree{Path: filepath.Join(many, "node_modules"), Kind: NodeModules}); !errors.Is(err, lockfile.ErrTooLarge) {
		t.Errorf("over the entry limit: %v", err)
	}
	project := tree(t, map[string]string{"src/a.js": "", "src/b.js": "", "lib/c.js": ""})
	if _, _, err := InProject(project); !errors.Is(err, lockfile.ErrTooLarge) {
		t.Errorf("finding over the entry limit: %v", err)
	}
}

func TestOnMachine(t *testing.T) {
	sys := tree(t, map[string]string{
		"usr/local/lib/node_modules/x/package.json":                                        "{}",
		"usr/lib/python3.12/site-packages/x":                                               "",
		"usr/lib/python3/dist-packages/x":                                                  "",
		"opt/homebrew/lib/node_modules/x":                                                  "",
		"Library/Frameworks/Python.framework/Versions/3.12/lib/python3.12/site-packages/x": "",
	})
	home := tree(t, map[string]string{
		".nvm/versions/node/v20.11.0/lib/node_modules/x":               "",
		".nvm/versions/node/v22.1.0/lib/node_modules/x":                "",
		".npm/_npx/0123abcd/node_modules/x":                            "",
		".local/lib/python3.12/site-packages/x":                        "",
		".local/share/pipx/venvs/black/lib/python3.12/site-packages/x": "",
		".local/share/uv/tools/ruff/lib/python3.12/site-packages/x":    "",
		"miniconda3/envs/data/lib/python3.11/site-packages/x":          "",
		"real-pyenv/versions/3.12.1/lib/python3.12/site-packages/x":    "",
		".pyenv": "->real-pyenv",
		"Library/Python/3.12/lib/python/site-packages/x":                               "",
		"Library/Application Support/pipx/venvs/httpie/lib/python3.12/site-packages/x": "",
	})
	noEnv := func(string) string { return "" }
	at := func(home string, getenv func(string) string, goos string) []Tree {
		return OnMachine(machine.Env{Home: home, Getenv: getenv, GOOS: goos, Root: sys})
	}
	shown := func(trees []Tree) []string {
		var out []string
		for _, tr := range trees {
			rel, err := filepath.Rel(sys, tr.Path)
			if err == nil && !strings.HasPrefix(rel, "..") {
				out = append(out, "/"+filepath.ToSlash(rel)+" "+tr.Kind)
				continue
			}
			out = append(out, tr.Shown+" "+tr.Kind)
		}
		return out
	}
	linux := []string{
		"/usr/local/lib/node_modules node_modules",
		"/opt/homebrew/lib/node_modules node_modules",
		"~/.nvm/versions/node/v20.11.0/lib/node_modules node_modules",
		"~/.nvm/versions/node/v22.1.0/lib/node_modules node_modules",
		"~/.npm/_npx/0123abcd/node_modules node_modules",
		"/usr/lib/python3.12/site-packages Python environment",
		"/usr/lib/python3/dist-packages Python environment",
		"~/.local/lib/python3.12/site-packages Python environment",
		"~/miniconda3/envs/data/lib/python3.11/site-packages Python environment",
		"~/.local/share/pipx/venvs/black/lib/python3.12/site-packages Python environment",
		"~/.local/share/uv/tools/ruff/lib/python3.12/site-packages Python environment",
	}
	if got := shown(at(home, noEnv, "linux")); !reflect.DeepEqual(got, linux) {
		t.Errorf("linux\n got %q\nwant %q", got, linux)
	}

	darwin := []string{
		"/usr/local/lib/node_modules node_modules",
		"/opt/homebrew/lib/node_modules node_modules",
		"~/.nvm/versions/node/v20.11.0/lib/node_modules node_modules",
		"~/.nvm/versions/node/v22.1.0/lib/node_modules node_modules",
		"~/.npm/_npx/0123abcd/node_modules node_modules",
		"/usr/lib/python3.12/site-packages Python environment",
		"/usr/lib/python3/dist-packages Python environment",
		"~/.local/lib/python3.12/site-packages Python environment",
		"~/Library/Python/3.12/lib/python/site-packages Python environment",
		"/Library/Frameworks/Python.framework/Versions/3.12/lib/python3.12/site-packages Python environment",
		"~/miniconda3/envs/data/lib/python3.11/site-packages Python environment",
		"~/Library/Application Support/pipx/venvs/httpie/lib/python3.12/site-packages Python environment",
		"~/.local/share/uv/tools/ruff/lib/python3.12/site-packages Python environment",
	}
	if got := shown(at(home, noEnv, "darwin")); !reflect.DeepEqual(got, darwin) {
		t.Errorf("darwin\n got %q\nwant %q", got, darwin)
	}

	env := map[string]string{"PYENV_ROOT": filepath.Join(home, "real-pyenv"), "NVM_DIR": filepath.Join(home, "nowhere")}
	withEnv := shown(at(home, func(k string) string { return env[k] }, "linux"))
	if !contains(withEnv, "~/real-pyenv/versions/3.12.1/lib/python3.12/site-packages Python environment") {
		t.Errorf("PYENV_ROOT not followed: %q", withEnv)
	}
	if contains(withEnv, "~/.nvm/versions/node/v20.11.0/lib/node_modules node_modules") {
		t.Errorf("NVM_DIR set elsewhere, and ~/.nvm still read: %q", withEnv)
	}

	if got := at("", noEnv, "linux"); len(got) != 4 {
		t.Errorf("with no home, only the system's own folders: %q", shown(got))
	}

	winHome := tree(t, map[string]string{
		"AppData/Roaming/npm/node_modules/x":                          "",
		"AppData/Local/npm-cache/_npx/abc/node_modules/x":             "",
		"AppData/Local/Programs/Python/Python312/Lib/site-packages/x": "",
		"AppData/Roaming/Python/Python312/site-packages/x":            "",
		"AppData/Roaming/uv/data/tools/ruff/Lib/site-packages/x":      "",
		"pipx/venvs/black/Lib/site-packages/x":                        "",
	})
	winEnv := map[string]string{"APPDATA": filepath.Join(winHome, "AppData", "Roaming"), "LOCALAPPDATA": filepath.Join(winHome, "AppData", "Local")}
	windows := []string{
		"~/AppData/Roaming/npm/node_modules node_modules",
		"~/AppData/Local/npm-cache/_npx/abc/node_modules node_modules",
		"~/AppData/Local/Programs/Python/Python312/Lib/site-packages Python environment",
		"~/AppData/Roaming/Python/Python312/site-packages Python environment",
		"~/pipx/venvs/black/Lib/site-packages Python environment",
		"~/AppData/Roaming/uv/data/tools/ruff/Lib/site-packages Python environment",
	}
	if got := shown(at(winHome, func(k string) string { return winEnv[k] }, "windows")); !reflect.DeepEqual(got, windows) {
		t.Errorf("windows\n got %q\nwant %q", got, windows)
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
