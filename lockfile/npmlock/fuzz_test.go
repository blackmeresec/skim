package npmlock

import (
	"os"
	"path/filepath"
	"testing"

	"blackmere.dev/skim/lockfile"
)

func FuzzRead(f *testing.F) {
	files, err := filepath.Glob(filepath.Join("testdata", "*.json"))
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
		"null",
		"[]",
		`{"lockfileVersion":99,"packages":{"node_modules/a":{"name":"b","version":"1.0.0","link":false}}}`,
		`{"lockfileVersion":1,"dependencies":{"x":{"version":"npm:@s/real@1.2.3","dependencies":{"y":{"version":"file:y"}}}}}`,
		`{"lockfileVersion":3,"packages":{"node_modules/a\u001b[31m":{"version":"1.0.0","resolved":"https://u:p@npm.internal.example/a.tgz"}}}`,
		`{"lockfileVersion":2,"packages":{"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz"}},` +
			`"dependencies":{"b":{"version":"npm:@s/c@1.0.0","resolved":"https://registry.npmjs.org/@s%2fc/-/c-2.0.0.tgz"}}}`,
		`{"lockfileVersion":2,"packages":{"packages/a":{},"node_modules/a":{"resolved":"packages/a","link":true}},"dependencies":{}}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := Read(data)
		if err != nil {
			return
		}
		if n := len(res.Packages) + res.NotRegistry; n > lockfile.MaxPackages {
			t.Fatalf("%d packages, over MaxPackages", n)
		}
		for _, p := range res.Packages {
			if !lockfile.PlainField(p.Ecosystem) || !lockfile.PlainField(p.Name) || !lockfile.PlainField(p.Version) {
				t.Fatalf("a field is not plain: %q %q %q", p.Ecosystem, p.Name, p.Version)
			}
			if p.Registry != "" && !lockfile.PlainField(p.Registry) {
				t.Fatalf("a registry is not plain: %q", p.Registry)
			}
		}
	})
}
