package caches

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"blackmere.dev/skim/installed"
	"blackmere.dev/skim/lockfile"
)

func seeds(f *testing.F, part string) {
	err := filepath.WalkDir("testdata", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.Contains(path, part) {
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

func FuzzIndexLine(f *testing.F) {
	seeds(f, "_cacache")
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, line := range strings.Split(string(data), "\n") {
			address, _, ok := indexLine([]byte(line))
			if !ok {
				continue
			}
			if name, version, ok := lockfile.TarballIdentity(address); ok {
				r := &reader{}
				r.keep(lockfile.NPM, name, version, lockfile.Public, "", day)
				for _, p := range r.packages {
					if !lockfile.PlainField(p.Name) || !lockfile.PlainField(p.Version) {
						t.Fatalf("kept %q %q", p.Name, p.Version)
					}
				}
			}
		}
	})
}

func archive(t *testing.T, data []byte, read func(string) ([]byte, error)) {
	path := filepath.Join(t.TempDir(), "x.body")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := read(path)
	if err == nil && len(got) > maxManifest {
		t.Fatalf("read %d bytes of a manifest", len(got))
	}
	if err == nil {
		name, version := installed.NPMManifest(got)
		pyName, pyVersion := installed.CoreMetadata(got)
		r := &reader{}
		r.keep(lockfile.NPM, name, version, lockfile.Public, "", day)
		r.keep(lockfile.PyPI, pyName, pyVersion, lockfile.Public, "", day)
		for _, p := range r.packages {
			if !lockfile.PlainField(p.Name) || !lockfile.PlainField(p.Version) {
				t.Fatalf("kept %q %q", p.Name, p.Version)
			}
		}
	}
}

func FuzzZip(f *testing.F) {
	seeds(f, ".zip")
	seeds(f, ".body")
	f.Fuzz(func(t *testing.T, data []byte) {
		archive(t, data, func(path string) ([]byte, error) { return zipMember(path, isPackageJSON) })
		archive(t, data, func(path string) ([]byte, error) { return zipMember(path, isWheelMetadata) })
	})
}

func FuzzSdist(f *testing.F) {
	seeds(f, ".body")
	f.Fuzz(func(t *testing.T, data []byte) {
		archive(t, data, sdistPKGINFO)
	})
}

func FuzzWheelName(f *testing.F) {
	for _, s := range []string{"six-1.16.0-py2.py3-none-any.whl", "a-1-2-cp3-cp3-x.whl", "-----.whl", ".whl"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, file string) {
		name, version, ok := wheelName(file)
		if !ok {
			return
		}
		r := &reader{}
		r.keep(lockfile.PyPI, name, version, lockfile.Public, "", day)
		for _, p := range r.packages {
			if !lockfile.PlainField(p.Name) || !lockfile.PlainField(p.Version) {
				t.Fatalf("kept %q %q", p.Name, p.Version)
			}
		}
	})
}
