package refs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"blackmere.dev/skim/lockfile"
)

func described(p lockfile.Package) string {
	from := map[lockfile.From]string{lockfile.Public: "public", lockfile.OtherRegistry: "other", lockfile.NotRegistry: "none"}[p.From]
	s := fmt.Sprintf("%s %s@%s %s", p.Ecosystem, p.Name, p.Version, from)
	if p.Registry != "" {
		s += " " + p.Registry
	}
	return s + " @ " + p.Where
}

func readSample(t *testing.T, path string) lockfile.Result {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", path))
	if err != nil {
		t.Fatal(err)
	}
	kind := Kind(path)
	if kind == "" {
		kind = shebang(filepath.Join("testdata", path))
	}
	return Read(path, kind, data)
}

func TestSamples(t *testing.T) {
	cases := []struct {
		path        string
		format      string
		packages    []string
		unpinned    int
		notRegistry int
	}{
		{
			path: "written/app.ts", format: "TypeScript", unpinned: 4,
			packages: []string{
				"npm @scope/colors@1.0.0 public @ written/app.ts:2",
				"npm canvas-confetti@1.9.2 public @ written/app.ts:10",
				"npm chalk@5.3.0 public @ written/app.ts:1",
				"npm htmx.org@1.9.10 public @ written/app.ts:9",
				"npm lit@3.1.0 public @ written/app.ts:8",
				"npm lodash-es@4.17.21 public @ written/app.ts:12",
				"npm node-ipc@10.1.1 public @ written/app.ts:18",
				"npm party-js@2.2.0 public @ written/app.ts:14",
				"npm preact@10.19.2 public @ written/app.ts:5",
				"npm react@17.0.1 public @ written/app.ts:11",
				"npm react@18.3.1 public @ written/app.ts:4",
				"npm uuid@9.0.1 public @ written/app.ts:13",
			},
		},
		{
			path: "written/index.html", format: "HTML", unpinned: 1,
			packages: []string{
				"npm alpinejs@3.13.3 public @ written/index.html:6",
				"npm bootstrap@5.3.2 public @ written/index.html:4",
				"npm canvas-confetti@1.6.0 public @ written/index.html:10",
			},
		},
		{
			path: "written/script.py", format: "Python", unpinned: 1, notRegistry: 1,
			packages: []string{
				"pypi attrs@23.2.0 public @ written/script.py:8",
				"pypi requests@2.31.0 public @ written/script.py:5",
				"pypi rich@13.7.0 public @ written/script.py:6",
			},
		},
		{
			path: "written/setup.sh", format: "shell script", unpinned: 6, notRegistry: 3,
			packages: []string{
				"npm @company/pkg@2.0.0 other npm.example.com @ written/setup.sh:9",
				"npm chalk@5.3.0 public @ written/setup.sh:15",
				"npm cowsay@1.5.0 public @ written/setup.sh:14",
				"npm create-vite@5.1.0 public @ written/setup.sh:10",
				"npm degit@2.8.4 public @ written/setup.sh:12",
				"npm marked@11.1.1 public @ written/setup.sh:19",
				"npm serve@14.2.1 public @ written/setup.sh:13",
				"npm typescript@5.3.3 public @ written/setup.sh:8",
				"npm zod@3.22.4 public @ written/setup.sh:14",
				"pypi black@24.1.0 public @ written/setup.sh:7",
				"pypi cowsay@6.1 public @ written/setup.sh:7",
				"pypi idna@3.6 public @ written/setup.sh:6",
				"pypi internal-tool@1.0.0 other pypi.example.com @ written/setup.sh:5",
				"pypi requests@2.31.0 public @ written/setup.sh:3",
				"pypi ruff@0.3.0 public @ written/setup.sh:6",
				"pypi six@1.16.0 public @ written/setup.sh:4",
			},
		},
		{
			path: "written/Dockerfile", format: "Dockerfile",
			packages: []string{
				"npm express@4.18.2 public @ written/Dockerfile:10",
				"npm htmx.org@1.9.10 public @ written/Dockerfile:11",
				"npm pnpm@8.15.0 public @ written/Dockerfile:10",
				"pypi flask@3.0.0 public @ written/Dockerfile:3",
				"pypi gunicorn@21.2.0 public @ written/Dockerfile:3",
				"pypi pydantic@2.5.3 public @ written/Dockerfile:9",
				"pypi uvicorn@0.25.0 public @ written/Dockerfile:8",
			},
		},
		{
			path: "written/Makefile", format: "Makefile",
			packages: []string{"pypi black@23.12.1 public @ written/Makefile:4"},
		},
		{
			path: "written/.github/workflows/ci.yml", format: "CI steps",
			packages: []string{
				"npm eslint@8.56.0 public @ written/.github/workflows/ci.yml:8",
				"pypi pytest@7.4.4 public @ written/.github/workflows/ci.yml:10",
			},
		},
		{
			path: "written/package.json", format: "package.json scripts", unpinned: 1,
			packages: []string{"npm husky@8.0.3 public @ written/package.json:8"},
		},
		{
			path: "written/notebook.ipynb", format: "Jupyter notebook", unpinned: 1,
			packages: []string{"pypi pandas@2.1.4 public @ written/notebook.ipynb cell 2"},
		},
		{
			path: "written/deno.json", format: "Deno imports",
			packages: []string{
				"npm chalk@5.3.0 public @ written/deno.json:3",
				"npm react@18.2.0 public @ written/deno.json:4",
			},
		},
		{
			path: "written/bin/deploy", format: "shell script",
			packages: []string{"npm vercel@33.0.1 public @ written/bin/deploy:2"},
		},
		{path: "real/pip/.github/workflows/ci.yml", format: "CI steps", unpinned: 7, notRegistry: 6},
		{
			path: "real/fresh/deno.json", format: "Deno imports", unpinned: 22,
			packages: []string{
				"npm esbuild@0.25.7 public @ real/fresh/deno.json:59",
				"npm esbuild-wasm@0.25.7 public @ real/fresh/deno.json:60",
				"npm postcss@8.5.6 public @ real/fresh/deno.json:88",
			},
		},
		{path: "real/pep723-example.py", format: "Python", unpinned: 2},
		{path: "real/python/Dockerfile", format: "Dockerfile"},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			got := readSample(t, c.path)
			var packages []string
			for _, p := range got.Packages {
				packages = append(packages, described(p))
			}
			if !reflect.DeepEqual(packages, c.packages) {
				t.Errorf("packages:\n got %q\nwant %q", packages, c.packages)
			}
			if got.Unpinned != c.unpinned || got.NotRegistry != c.notRegistry || got.Format != c.format {
				t.Errorf("unpinned %d, not from a registry %d, format %q; want %d, %d, %q",
					got.Unpinned, got.NotRegistry, got.Format, c.unpinned, c.notRegistry, c.format)
			}
		})
	}
}

func TestKind(t *testing.T) {
	for path, want := range map[string]string{
		"src/a.tsx": JS, "x.mjs": JS, "page.HTML": HTML, "tool.py": Python, "n.ipynb": Notebook,
		"run.sh": Shell, "Dockerfile": Docker, "dockerfile": Docker, "Dockerfile.dev": Docker,
		"api.Dockerfile": Docker, "Containerfile": Docker, "Makefile": Make, "rules.mk": Make,
		"justfile": Make, ".github/workflows/ci.yml": CI, "sub/.github/workflows/x.yaml": CI,
		".gitlab-ci.yml": CI, ".circleci/config.yml": CI, ".devcontainer/devcontainer.json": CI,
		"package.json": Package, "deno.jsonc": Deno, "README.md": "", "docs/install.txt": "",
		"config.yml": "", ".github/dependabot.yml": "", "workflows/ci.yml": "", "data.json": "",
	} {
		if got := Kind(path); got != want {
			t.Errorf("Kind(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestIn(t *testing.T) {
	root := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("src/app.ts", `import x from "npm:chalk@5.3.0"`)
	write("node_modules/dep/index.js", `import x from "npm:chalk@5.3.0"`)
	write(".venv/bin/activate.sh", "pip install x==1.0.0")
	write(".git/hooks/pre-commit.sh", "npx x@1.0.0")
	write(".github/workflows/ci.yml", "- run: npx x@1.0.0")
	write("scripts/release", "#!/bin/sh\nnpm i x@1.0.0\n")
	write("scripts/LICENSE", "MIT")
	write("docs/README.md", "npm install x@1.0.0")
	write("big.js", strings.Repeat("x", maxFile+1))
	if err := os.Symlink(filepath.Join(root, "src/app.ts"), filepath.Join(root, "linked.ts")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "src"), filepath.Join(root, "linked-dir")); err != nil {
		t.Fatal(err)
	}
	files, links, skipped, err := In(root)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range files {
		got = append(got, f.Shown+" "+f.Kind)
	}
	want := []string{".github/workflows/ci.yml ci", "scripts/release shell", "src/app.ts js"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("files %q, want %q", got, want)
	}
	if !reflect.DeepEqual(links, []string{"linked.ts"}) {
		t.Errorf("links %q", links)
	}
	if skipped != 1 {
		t.Errorf("skipped %d, want 1 (big.js)", skipped)
	}
}

func TestInLimits(t *testing.T) {
	root := t.TempDir()
	for i := range 5 {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("f%d.js", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	saved := maxEntries
	maxEntries = 3
	_, _, _, err := In(root)
	maxEntries = saved
	if !errors.Is(err, ErrTooMany) {
		t.Errorf("over the entry limit: %v", err)
	}
	deep := root
	for range lockfile.MaxDepth + 1 {
		deep = filepath.Join(deep, "d")
	}
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := In(root); !errors.Is(err, ErrTooMany) {
		t.Errorf("over the depth limit: %v", err)
	}
}

func TestHostile(t *testing.T) {
	t.Run("a file over the limit gives nothing", func(t *testing.T) {
		data := []byte(`import x from "npm:chalk@5.3.0"` + strings.Repeat(" ", maxFile))
		if got := Read("big.js", JS, data); len(got.Packages)+got.Unpinned != 0 {
			t.Errorf("read %+v", got)
		}
	})
	t.Run("at most maxRefs references a file", func(t *testing.T) {
		var b strings.Builder
		for i := range maxRefs + 5 {
			fmt.Fprintf(&b, "pip install p%d==1.0.0\n", i)
		}
		got := Read("many.sh", Shell, []byte(b.String()))
		if n := len(got.Packages) + got.Unpinned + got.NotRegistry; n != maxRefs {
			t.Errorf("%d references kept, want %d", n, maxRefs)
		}
	})
	t.Run("control characters are not a name", func(t *testing.T) {
		got := Read("x.js", JS, []byte("import a from \"npm:ch\x1balk@5.3.0\"\nimport b from \"https://unpkg.com/a\x07b@1.0.0\"\n"))
		if len(got.Packages) != 0 {
			t.Errorf("kept %+v", got.Packages)
		}
	})
	t.Run("a name or version longer than a field", func(t *testing.T) {
		long := strings.Repeat("a", lockfile.MaxField+1)
		data := "import a from \"npm:" + long + "@1.0.0\"\nimport b from \"https://unpkg.com/x@1.0.0-" + long + "\"\n"
		got := Read("x.js", JS, []byte(data))
		if len(got.Packages) != 0 || got.Unpinned != 2 {
			t.Errorf("kept %+v, %d unpinned; want none kept, 2 unpinned", got.Packages, got.Unpinned)
		}
	})
	t.Run("a requirement with a control character", func(t *testing.T) {
		got := Read("x.sh", Shell, []byte("pip install \"re\x1bquests==2.31.0\"\n"))
		for _, p := range got.Packages {
			if !lockfile.PlainField(p.Name) || !lockfile.PlainField(p.Version) {
				t.Errorf("kept %q", p.Name)
			}
		}
	})
	t.Run("a Dockerfile of endless continuations", func(t *testing.T) {
		data := "RUN pip install a==1.0.0 \\\n" + strings.Repeat("  \\\n", 10_000) + "  b==2.0.0\n"
		got := Read("Dockerfile", Docker, []byte(data))
		if len(got.Packages) != 2 || got.Packages[1].Line != 1 {
			t.Errorf("read %+v", got.Packages)
		}
	})
	t.Run("an unclosed PEP 723 block", func(t *testing.T) {
		got := Read("x.py", Python, []byte("# /// script\n# dependencies = [\"requests==2.31.0\"]\n"))
		if len(got.Packages) != 0 {
			t.Errorf("read %+v", got.Packages)
		}
	})
	t.Run("a notebook that is not JSON", func(t *testing.T) {
		if got := Read("x.ipynb", Notebook, []byte("{\"cells\": [")); len(got.Packages) != 0 {
			t.Errorf("read %+v", got.Packages)
		}
	})
	t.Run("a line of a mebibyte", func(t *testing.T) {
		data := "npx a@1.0.0 " + strings.Repeat("b", 1<<20) + "\n"
		if got := Read("x.sh", Shell, []byte(data)); len(got.Packages) != 1 {
			t.Errorf("read %+v", got.Packages)
		}
	})
}
