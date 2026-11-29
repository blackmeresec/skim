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
	got := Run(packages, Against{Copy: testCopy(t)})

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
	got := Run(packages, Against{Copy: testCopy(t)})
	if want := packages[:3]; !reflect.DeepEqual(got.Undecided, want) {
		t.Errorf("undecided %+v, want %+v", got.Undecided, want)
	}
	if len(got.Findings) != 1 || got.Findings[0].Package.Name != "acme-internal" {
		t.Errorf("findings: %+v", got.Findings)
	}
}

func TestNothingPinnedNothingFound(t *testing.T) {
	got := Run(nil, Against{Copy: testCopy(t)})
	if got.Checked != 0 || len(got.Findings) != 0 {
		t.Errorf("%+v", got)
	}
}

func testList(t *testing.T) *indexcopy.SuspiciousList {
	t.Helper()
	seed := sha256.Sum256([]byte("check test key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	suspects := []indexcopy.Suspect{
		{Ecosystem: indexcopy.NPM, Name: "node-ipc", Version: "10.1.1", Review: "R-1", Flagged: "2026-11-28", Until: "2026-12-12", Note: "Also on the list."},
		{Ecosystem: indexcopy.NPM, Name: "left-pad", Version: "1.3.1", Review: "R-2", Flagged: "2026-11-28", Until: "2026-12-12", Note: "Obfuscated code that starts a shell."},
		{Ecosystem: indexcopy.NPM, Name: "is-odd", Version: "3.0.2", Review: "R-3", Flagged: "2026-11-28", Until: "2026-11-30", Note: "Its last day has passed by the day the test asks."},

		{Ecosystem: indexcopy.PyPI, Name: "requests", Version: "2.33", Review: "R-4", Flagged: "2026-11-29", Until: "2026-12-13", Note: "A new address that receives the environment."},
	}
	var file bytes.Buffer
	head := indexcopy.Head{Made: time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC), Seq: 1}
	if err := indexcopy.WriteSuspicious(&file, head, suspects, private); err != nil {
		t.Fatal(err)
	}
	l, err := indexcopy.OpenSuspicious(file.Bytes(), []ed25519.PublicKey{private.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestAReleaseOnTheListIsSuspiciousOnlyWhereTheCopyFlagsNothing(t *testing.T) {
	npm := func(name, version string) lockfile.Package {
		return lockfile.Package{Ecosystem: lockfile.NPM, Name: name, Version: version}
	}
	packages := []lockfile.Package{
		npm("node-ipc", "10.1.1"),
		npm("left-pad", "1.3.1"),
		npm("left-pad", "1.3.0"),
		npm("is-odd", "3.0.2"),
		{Ecosystem: lockfile.PyPI, Name: "Requests", Version: "2.33.0"},
	}
	today := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	got := Run(packages, Against{Copy: testCopy(t), List: testList(t), Today: today})

	if len(got.Findings) != 1 || got.Findings[0].Package != packages[0] || got.Findings[0].Level != Confirmed {
		t.Fatalf("confirmed: %+v, want node-ipc 10.1.1 alone, from the copy", got.Findings)
	}
	if got.Findings[0].Records[0] != "GHSA-97m3-w2cp-4xx6" {
		t.Errorf("node-ipc stands on %v, want the copy's record", got.Findings[0].Records)
	}
	want := []Finding{
		{Package: packages[1], Level: Suspicious, Records: []string{"R-2"}, Since: "2026-11-28", Note: "Obfuscated code that starts a shell.", Until: "2026-12-12"},
		{Package: packages[4], Level: Suspicious, Records: []string{"R-4"}, Since: "2026-11-29", Note: "A new address that receives the environment.", Until: "2026-12-13"},
	}
	if !reflect.DeepEqual(got.Suspicious, want) {
		t.Errorf("suspicious:\n%+v\nwant:\n%+v", got.Suspicious, want)
	}

	none := Run(packages, Against{Copy: testCopy(t), Today: today})
	if len(none.Suspicious) != 0 || !reflect.DeepEqual(none.Findings, got.Findings) {
		t.Errorf("with no list: %+v", none)
	}
}

func TestALevelIsReadAsItIsWritten(t *testing.T) {
	for _, l := range []Level{Confirmed, Suspicious} {
		if back, ok := LevelOf(l.String()); !ok || back != l {
			t.Errorf("%v read back as %v, %v", l, back, ok)
		}
	}
	for _, s := range []string{"", "Suspicious", "compromised", "all"} {
		if _, ok := LevelOf(s); ok {
			t.Errorf("%q was read as a level", s)
		}
	}
}
