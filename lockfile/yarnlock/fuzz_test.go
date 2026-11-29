package yarnlock

import (
	"path/filepath"
	"testing"

	"blackmere.dev/skim/lockfile"
)

func FuzzRead(f *testing.F) {
	files, err := filepath.Glob(filepath.Join("testdata", "*.lock"))
	if err != nil {
		f.Fatal(err)
	}
	for _, file := range files {
		f.Add(sample(f, filepath.Base(file)))
	}
	f.Add(classicLock("\"a\\\"b@^1\", c@1:\n  version \"1\"\n  resolved \"https://u:p@h:1/@s%2fa/-/a-2.tgz#x\"\n"))
	f.Add(classicLock("\"x@npm:@s/y@1\":\n  version \"1\\u0000\"\n  dependencies:\n    z \"1\"\n"))
	f.Add(berryLock("\"a@npm:^1\":\n  version: 1\n  resolution: \"a@npm:2::__archiveUrl=https%3A%2F%2Fh%2Fa.tgz\"\n  dependenciesMeta:\n    b:\n      optional: true\n"))
	f.Add(berryLock("\"a@npm:^1\": &x\n  version: *x\n"))
	f.Add([]byte("__metadata:\n  version: 11\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Read(data)
		if err != nil {
			return
		}
		if len(got.Packages) > lockfile.MaxPackages {
			t.Fatalf("%d packages, over the limit of %d", len(got.Packages), lockfile.MaxPackages)
		}
		for _, p := range got.Packages {
			if !lockfile.PlainField(p.Name) || !lockfile.PlainField(p.Version) {
				t.Fatalf("a field that is not plain: %q %q", p.Name, p.Version)
			}
			if p.Registry != "" && !lockfile.PlainField(p.Registry) {
				t.Fatalf("a host that is not plain: %q", p.Registry)
			}
		}
	})
}
