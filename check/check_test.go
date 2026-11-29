package check

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"reflect"
	"testing"
	"time"

	"blackmere.dev/skim/indexcopy"
	"blackmere.dev/skim/lockfile"
)

func testCopy(t *testing.T) *indexcopy.Copy {
	t.Helper()
	seed := sha256.Sum256([]byte("check test key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	entries := []indexcopy.Entry{
		{Ecosystem: indexcopy.NPM, Name: "node-ipc", Ranges: []indexcopy.Range{{From: "10.1.1", To: "10.1.3"}}, Records: []string{"GHSA-97m3-w2cp-4xx6"}, Since: "2022-03-16", Note: "Embedded malicious code."},
		{Ecosystem: indexcopy.NPM, Name: "colors", Ranges: []indexcopy.Range{{From: "1.4.1", To: "1.4.2", Through: true}}, Records: []string{"GHSA-5rqg-jm4f-cqx7"}},
		{Ecosystem: indexcopy.NPM, Name: "crossenv", Ranges: []indexcopy.Range{{To: "1.0.1", Through: true}}, Records: []string{"GHSA-c2m4-w5hm-vqjw"}},
		{Ecosystem: indexcopy.NPM, Name: "acme-internal", All: true, Records: []string{"MAL-2026-0001"}},
		{Ecosystem: indexcopy.PyPI, Name: "mistralai", Versions: []indexcopy.Flagged{{Version: "2.4.6"}}, Records: []string{"GHSA-wx9m-wx4f-4cmg", "MAL-2026-3608"}},
		{Ecosystem: indexcopy.PyPI, Name: "flask-login", All: true, Records: []string{"TEST-1"}},
	}
	var file bytes.Buffer
	head := indexcopy.Head{Made: time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC), Seq: 1}
	if err := indexcopy.Write(&file, head, entries, private); err != nil {
		t.Fatal(err)
	}
	c, err := indexcopy.Open(file.Bytes(), []ed25519.PublicKey{private.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRun(t *testing.T) {
	npm := func(name, version string) lockfile.Package {
		return lockfile.Package{Ecosystem: lockfile.NPM, Name: name, Version: version}
	}
	pypi := func(name, version string) lockfile.Package {
		return lockfile.Package{Ecosystem: lockfile.PyPI, Name: name, Version: version}
	}
	mirrored := lockfile.Package{Ecosystem: lockfile.NPM, Name: "node-ipc", Version: "10.1.2", From: lockfile.OtherRegistry, Registry: "npm.internal.example"}
	namesake := lockfile.Package{Ecosystem: lockfile.NPM, Name: "acme-internal", Version: "3.2.1", From: lockfile.OtherRegistry, Registry: "npm.internal.example", Line: 40}

	packages := []lockfile.Package{
		npm("express", "4.19.2"),
		npm("node-ipc", "10.1.1"),
		npm("node-ipc", "10.1.3"),
		npm("node-ipc", "9.2.1"),
		npm("colors", "1.4.2"),
		npm("colors", "1.4.0"),

		npm("crossenv", "0.0.1-security"),
		npm("crossenv", "6.0.5"),

		npm("mistralai", "2.4.6"),
		npm("flask-login", "0.6.3"),
		pypi("mistralai", "2.4.6"),
		pypi("mistralai", "2.4.7"),

		pypi("Flask_Login", "0.6.3"),
		pypi("node-ipc", "10.1.1"),
		mirrored,
		namesake,
	}
	got := Run(packages, testCopy(t))

	want := []Finding{
		{Package: npm("node-ipc", "10.1.1"), MoveTo: "10.1.3", Records: []string{"GHSA-97m3-w2cp-4xx6"}, Since: "2022-03-16", Note: "Embedded malicious code."},
		{Package: npm("colors", "1.4.2"), Records: []string{"GHSA-5rqg-jm4f-cqx7"}},
		{Package: npm("crossenv", "0.0.1-security"), Records: []string{"GHSA-c2m4-w5hm-vqjw"}},
		{Package: pypi("mistralai", "2.4.6"), Records: []string{"GHSA-wx9m-wx4f-4cmg", "MAL-2026-3608"}},
		{Package: pypi("Flask_Login", "0.6.3"), Remove: true, Records: []string{"TEST-1"}},

		{Package: mirrored, MoveTo: "10.1.3", Records: []string{"GHSA-97m3-w2cp-4xx6"}, Since: "2022-03-16", Note: "Embedded malicious code."},
		{Package: namesake, Remove: true, Records: []string{"MAL-2026-0001"}},
	}
	if got.Checked != len(packages) {
		t.Errorf("checked %d, want %d", got.Checked, len(packages))
	}
	if len(got.Undecided) != 0 {
		t.Errorf("undecided: %+v", got.Undecided)
	}
	if len(got.Findings) != len(want) {
		t.Fatalf("%d findings, want %d: %+v", len(got.Findings), len(want), got.Findings)
	}
	for i := range want {
		if !reflect.DeepEqual(got.Findings[i], want[i]) {
			t.Errorf("finding %d:\n got %+v\nwant %+v", i, got.Findings[i], want[i])
		}
	}
}

func TestAVersionThatCannotBePlacedIsNotPassedAsClear(t *testing.T) {
	npm := func(name, version string) lockfile.Package {
		return lockfile.Package{Ecosystem: lockfile.NPM, Name: name, Version: version}
	}
	packages := []lockfile.Package{
		npm("node-ipc", "banana"),
		npm("node-ipc", "v10.1.1"),
		npm("node-ipc", "10.1"),

		npm("node-ipc", "11.0.0"),

		npm("express", "banana"),

		{Ecosystem: lockfile.PyPI, Name: "mistralai", Version: "banana"},

		npm("acme-internal", "banana"),
	}
	got := Run(packages, testCopy(t))
	if want := packages[:3]; !reflect.DeepEqual(got.Undecided, want) {
		t.Errorf("undecided %+v, want %+v", got.Undecided, want)
	}
	if len(got.Findings) != 1 || got.Findings[0].Package.Name != "acme-internal" {
		t.Errorf("findings: %+v", got.Findings)
	}
}

func TestNothingPinnedNothingFound(t *testing.T) {
	got := Run(nil, testCopy(t))
	if got.Checked != 0 || len(got.Findings) != 0 {
		t.Errorf("%+v", got)
	}
}
