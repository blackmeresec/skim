package installed

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"blackmere.dev/skim/lockfile"
)

func seeds(f *testing.F, name string) {
	err := filepath.WalkDir("testdata", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || entry.Type()&fs.ModeSymlink != 0 || !strings.HasSuffix(path, name) {
			return err
		}
		data, err := os.ReadFile(path)
		if err == nil {
			f.Add(data)
		}
		return err
	})
	if err != nil {
		f.Fatal(err)
	}
}

func keptPlain(t *testing.T, name, version string) {
	r := &reader{}
	r.keep(lockfile.NPM, name, version, "fuzzed")
	for _, p := range r.packages {
		if !lockfile.PlainField(p.Name) || !lockfile.PlainField(p.Version) {
			t.Fatalf("kept %q %q", p.Name, p.Version)
		}
	}
	if len(r.packages)+r.unread != 1 {
		t.Fatalf("one manifest gave %d packages and %d unread", len(r.packages), r.unread)
	}
}

func FuzzNPMManifest(f *testing.F) {
	seeds(f, "package.json")
	f.Fuzz(func(t *testing.T, data []byte) {
		name, version := NPMManifest(data)
		keptPlain(t, name, version)
	})
}

func FuzzHeaders(f *testing.F) {
	seeds(f, "METADATA")
	seeds(f, "PKG-INFO")
	f.Fuzz(func(t *testing.T, data []byte) {
		name, version := CoreMetadata(data)
		keptPlain(t, name, version)
	})
}
