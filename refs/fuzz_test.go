package refs

import (
	"os"
	"path/filepath"
	"testing"

	"blackmere.dev/skim/find"
	"blackmere.dev/skim/lockfile"
)

var kinds = []string{JS, HTML, Python, Notebook, Shell, Docker, Make, CI, Package, Deno}

func FuzzRead(f *testing.F) {
	err := filepath.WalkDir("testdata", func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i := range kinds {
			f.Add(uint8(i), data)
		}
		return nil
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, which uint8, data []byte) {
		got := Read("fuzzed", kinds[int(which)%len(kinds)], data)
		if n := len(got.Packages) + got.Unpinned + got.NotRegistry; n > maxRefs {
			t.Fatalf("%d references from one file", n)
		}
		for _, p := range got.Packages {
			if !lockfile.PlainField(p.Name) || !lockfile.PlainField(p.Version) {
				t.Fatalf("kept %q %q", p.Name, p.Version)
			}
			if p.Registry != "" && !lockfile.PlainField(p.Registry) {
				t.Fatalf("kept registry %q", p.Registry)
			}
			if find.Printable(p.Where) != p.Where {
				t.Fatalf("where %q is not printable", p.Where)
			}
		}
	})
}
