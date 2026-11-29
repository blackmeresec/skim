package pnpmlock

import (
	"os"
	"path/filepath"
	"testing"

	"blackmere.dev/skim/lockfile"
)

func FuzzRead(f *testing.F) {
	files, err := filepath.Glob(filepath.Join("testdata", "*.yaml"))
	if err != nil {
		f.Fatal(err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	for _, seed := range []string{
		"",
		"lockfileVersion: '9.0'",
		v9 + "  ? a@1.0.0\n  : resolution: {integrity: x}\n",
		v9 + "  a@1.0.0:\n    deprecated: |-\n      text\n    resolution: {tarball: 'https://registry.npmjs.org/b/-/b-2.0.0.tgz'}\n",
		v9 + "  \"\\x6eode-ipc@10.1.1(((a@1)))\":\n    resolution: &a {integrity: *a}\n",
		"lockfileVersion: 5.4\ndependencies:\n  a: link:../a\npackages:\n  /a/1.0.0_b@1:\n    resolution: {type: git}\n",
		"---\nlockfileVersion: '9.0'\n---\n{\n\t\"lockfileVersion\": \"13.0\",\n\t\"packages\": {\"a@work:1.0.0\": {},},\n}\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := Read(data)
		if err != nil {
			return
		}
		if len(res.Packages) > lockfile.MaxPackages {
			t.Fatalf("%d packages, over the limit", len(res.Packages))
		}
		if res.NotRegistry > lockfile.MaxPackages {
			t.Fatalf("%d not from a registry, over the limit", res.NotRegistry)
		}
		for _, p := range res.Packages {
			if !lockfile.PlainField(p.Name) || !lockfile.PlainField(p.Version) {
				t.Fatalf("a field that is not plain: %q %q", p.Name, p.Version)
			}
			if p.Registry != "" && !lockfile.PlainField(p.Registry) {
				t.Fatalf("a registry that is not plain: %q", p.Registry)
			}
		}
	})
}
