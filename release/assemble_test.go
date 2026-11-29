package release

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func programs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range Programs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("the program "+name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, SumsFile), []byte("not this one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func aRelease(t *testing.T) Release {
	t.Helper()
	return Release{
		Version:   "0.1.0",
		Commit:    "0123456789abcdef0123456789abcdef01234567",
		BaseURL:   "https://get.example.test/skim/0.1.0",
		Image:     "golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280",
		GoVersion: "go1.27.4",
		Notes:     []byte("The first release.\n\n- `blackmere skim` checks lockfiles.\n"),
		Key:       &newKey(t).PublicKey,
	}
}

func TestAssemble(t *testing.T) {
	r := aRelease(t)
	from := programs(t)
	out := filepath.Join(t.TempDir(), "release", r.Version)
	if err := Assemble(r, from, out); err != nil {
		t.Fatalf("Assemble: %v", err)
	}

	entries, err := os.ReadDir(out)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	want := append(slices.Clone(Programs), InstallFile, NotesFile, SumsFile)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Errorf("the folder holds %v, want %v", names, want)
	}
	for name, mode := range map[string]os.FileMode{Programs[0]: 0o755, InstallFile: 0o644, NotesFile: 0o644, SumsFile: 0o644} {
		if info, err := os.Stat(filepath.Join(out, name)); err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s: mode %v, want %v (%v)", name, info.Mode().Perm(), mode, err)
		}
	}

	sums, err := CheckFolder(out)
	if err != nil {
		t.Fatalf("the folder does not check: %v", err)
	}
	var listed []string
	for _, s := range sums {
		listed = append(listed, s.Name)
	}
	if !slices.IsSorted(listed) || len(listed) != len(Programs)+2 {
		t.Errorf("SHA256SUMS lists %v", listed)
	}

	script := read(t, filepath.Join(out, InstallFile))
	key, err := PublicKeyPEM(r.Key)
	if err != nil {
		t.Fatal(err)
	}
	for _, has := range []string{"version='0.1.0'", "base='https://get.example.test/skim/0.1.0'", "allow_http='no'", "<<'KEY'\n" + string(key) + "KEY\n", "\nblackmere_install \"$@\"\n"} {
		if !strings.Contains(script, has) {
			t.Errorf("install.sh does not have %q", has)
		}
	}
	if left := regexp.MustCompile(`@[A-Z_]+@`).FindString(script); left != "" {
		t.Errorf("install.sh still has %s", left)
	}
	for _, never := range []*regexp.Regexp{regexp.MustCompile(`sudo`), regexp.MustCompile(`eval`), regexp.MustCompile(`curl[^\n|]*\|\s*(ba)?sh`)} {
		if found := never.FindString(script); found != "" {
			t.Errorf("install.sh has %q in it", found)
		}
	}

	notes := read(t, filepath.Join(out, NotesFile))
	fingerprint, err := Fingerprint(r.Key)
	if err != nil {
		t.Fatal(err)
	}
	for _, has := range []string{
		"# blackmere 0.1.0\n", r.Commit, r.Image, "Go 1.27.4", "The first release.\n\n- `blackmere skim` checks lockfiles.\n",
		"curl -fsSL https://get.example.test/skim/0.1.0/install.sh | sh",
		"openssl dgst -sha256 -verify blackmere-release.pub.pem -signature SHA256SUMS.sig SHA256SUMS",
		"| sha256sum -c", "| shasum -a 256 -c", "certutil -hashfile",
		string(key), fingerprint, "scripts/in-container --fresh -- scripts/build",
	} {
		if !strings.Contains(notes, has) {
			t.Errorf("RELEASE.md does not have %q", has)
		}
	}
	for _, s := range sums {
		if s.Name != NotesFile && !strings.Contains(notes, s.SHA256+"  "+s.Name+"\n") {
			t.Errorf("RELEASE.md does not give the checksum of %s", s.Name)
		}
	}

	again := filepath.Join(t.TempDir(), "again")
	if err := Assemble(r, from, again); err != nil {
		t.Fatal(err)
	}
	for _, name := range want {
		if !bytes.Equal([]byte(read(t, filepath.Join(out, name))), []byte(read(t, filepath.Join(again, name)))) {
			t.Errorf("%s differs between two folders made from the same release", name)
		}
	}

	if err := Assemble(r, from, out); err == nil {
		t.Error("a release folder was made where one was")
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAssembleForATest(t *testing.T) {
	r := aRelease(t)
	r.BaseURL, r.AllowHTTP = "http://skim-release-server:8080", true
	out := filepath.Join(t.TempDir(), "out")
	if err := Assemble(r, programs(t), out); err != nil {
		t.Fatal(err)
	}
	if script := read(t, filepath.Join(out, InstallFile)); !strings.Contains(script, "allow_http='yes'") || !strings.Contains(script, "base='http://skim-release-server:8080'") {
		t.Error("install.sh made for a test does not allow its http:// address")
	}
}

func TestAssembleRefuses(t *testing.T) {
	cases := map[string]func(r *Release){
		"the version of no release": func(r *Release) { r.Version = "0.0.0-dev" },
		"a version with a v":        func(r *Release) { r.Version = "v0.1.0" },
		"a version with two words":  func(r *Release) { r.Version = "0.1.0-rc.1" },
		"a version with a quote":    func(r *Release) { r.Version = "0.1'0" },
		"no version":                func(r *Release) { r.Version = "" },
		"a commit with changes":     func(r *Release) { r.Commit += "-changed" },
		"a commit cut short":        func(r *Release) { r.Commit = r.Commit[:12] },
		"no commit":                 func(r *Release) { r.Commit = "unknown" },
		"http without leave":        func(r *Release) { r.BaseURL = "http://get.example.test/skim" },
		"another scheme":            func(r *Release) { r.BaseURL = "ftp://get.example.test/skim" },
		"an address ending in /":    func(r *Release) { r.BaseURL += "/" },
		"an address with a quote":   func(r *Release) { r.BaseURL = "https://get.example.test/sk'im" },
		"an address with a space":   func(r *Release) { r.BaseURL = "https://get.example.test/sk im" },
		"an address with a query":   func(r *Release) { r.BaseURL = "https://get.example.test/skim?x=1" },
		"an address with a user":    func(r *Release) { r.BaseURL = "https://me@get.example.test/skim" },
		"no address":                func(r *Release) { r.BaseURL = "" },
		"notes that say nothing":    func(r *Release) { r.Notes = []byte(" \n\t\n") },
		"no notes":                  func(r *Release) { r.Notes = nil },
		"notes with an escape":      func(r *Release) { r.Notes = []byte("one\x1b[2Jtwo\n") },
		"notes that are not UTF-8":  func(r *Release) { r.Notes = []byte("one \xff two\n") },
		"notes too long":            func(r *Release) { r.Notes = bytes.Repeat([]byte("a"), maxNotes+1) },
		"an image with no digest":   func(r *Release) { r.Image = "golang:1.27.4-alpine" },
		"no Go version":             func(r *Release) { r.GoVersion = "" },
		"no key":                    func(r *Release) { r.Key = nil },
	}
	from := programs(t)
	for name, change := range cases {
		r := aRelease(t)
		change(&r)
		out := filepath.Join(t.TempDir(), "out")
		if err := Assemble(r, from, out); err == nil {
			t.Errorf("%s: made", name)
		}
		if _, err := os.Lstat(out); err == nil {
			t.Errorf("%s: refused, and the folder is there all the same", name)
		}
	}

	r := aRelease(t)
	missing := programs(t)
	if err := os.Remove(filepath.Join(missing, Programs[3])); err != nil {
		t.Fatal(err)
	}
	linked := programs(t)
	if err := os.Remove(filepath.Join(linked, Programs[0])); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(linked, Programs[1]), filepath.Join(linked, Programs[0])); err != nil {
		t.Fatal(err)
	}
	for name, from := range map[string]string{"a program missing": missing, "a program that is a link": linked} {
		out := filepath.Join(t.TempDir(), "out")
		if err := Assemble(r, from, out); err == nil {
			t.Errorf("%s: made", name)
		}
		if _, err := os.Lstat(out); err == nil {
			t.Errorf("%s: refused, and the folder begun is still there", name)
		}
	}
}
