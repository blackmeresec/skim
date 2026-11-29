package skim

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"blackmere.dev/skim/check"
	"blackmere.dev/skim/indexcopy"
	"blackmere.dev/skim/lockfile"
	"blackmere.dev/skim/setaside"
)

func testList(t *testing.T) *indexcopy.SuspiciousList {
	t.Helper()
	seed := sha256.Sum256([]byte("skim test key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	suspects := []indexcopy.Suspect{
		{Ecosystem: indexcopy.NPM, Name: "express", Version: "4.19.2", Review: "R-7", Flagged: "2026-11-25", Until: "2026-12-09", Note: "Obfuscated code that starts a shell."},
		{Ecosystem: indexcopy.NPM, Name: "node-ipc", Version: "10.1.1", Review: "R-8", Flagged: "2026-11-25", Until: "2026-12-09", Note: "Also on the list."},
	}
	var file bytes.Buffer
	if err := indexcopy.WriteSuspicious(&file, indexcopy.Head{Made: today, Seq: 3}, suspects, private); err != nil {
		t.Fatal(err)
	}
	l, err := indexcopy.OpenSuspicious(file.Bytes(), []ed25519.PublicKey{private.Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

var leftPad = check.Finding{
	Package: lockfile.Package{Ecosystem: lockfile.NPM, Name: "left-pad", Version: "1.3.1", Line: 12},
	Level:   check.Suspicious, Records: []string{"R-2"}, Since: "2026-11-28", Until: "2026-12-12",
	Note: "Obfuscated code that starts a shell.",
}

func TestTextForAReleaseUnderReview(t *testing.T) {
	r := Report{Lockfiles: []Lockfile{{Path: "package-lock.json", Named: 2, Checked: 2, ForReview: []check.Finding{leftPad}}}}
	want := "" +
		"package-lock.json         2 packages\n" +
		"Checking                  2/2\n" +
		"\n" +
		"! left-pad@1.3.1          suspicious, not proven\n" +
		"  why                     Obfuscated code that starts a shell.\n" +
		"  flagged                 2026-11-28 by Blackmere's watcher; under review until 2026-12-12\n" +
		"\n" +
		"✓ every other package     clear\n" +
		"\n" +
		"0 compromised. 1 suspicious, for review. Exit code 0.\n"
	if got := text(t, r); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}

	r.FailOn = check.Suspicious
	if got := text(t, r); !strings.HasSuffix(got, "1 suspicious, for review. Exit code 1.\n") {
		t.Errorf("failing on suspicious, the last line: %q", got[strings.LastIndex(got[:len(got)-1], "\n")+1:])
	}

	several := Report{Lockfiles: []Lockfile{
		{Path: "a/package-lock.json", Named: 2, Checked: 2, ForReview: []check.Finding{leftPad}},
		{Path: "b/package-lock.json", Named: 2, Checked: 2, Findings: []check.Finding{nodeIPC}, ForReview: []check.Finding{leftPad}},
	}}
	got := text(t, several)
	for _, line := range []string{"a/package-lock.json    ! 1 suspicious\n", "b/package-lock.json    ✗ 1 compromised, 1 suspicious\n"} {
		if !strings.Contains(got, line) {
			t.Errorf("several lockfiles: no %q in\n%s", line, got)
		}
	}
}

func TestTheExitCodeFollowsTheLevelAskedFor(t *testing.T) {
	undecided := lockfile.Package{Ecosystem: lockfile.NPM, Name: "node-ipc", Version: "banana"}
	for _, c := range []struct {
		name string
		l    Lockfile
		on   check.Level
		want int
	}{
		{"confirmed, failing on confirmed", Lockfile{Findings: []check.Finding{nodeIPC}}, check.Confirmed, ExitFinding},
		{"confirmed, failing on suspicious", Lockfile{Findings: []check.Finding{nodeIPC}}, check.Suspicious, ExitFinding},
		{"suspicious, failing on confirmed", Lockfile{ForReview: []check.Finding{leftPad}}, check.Confirmed, ExitClear},
		{"suspicious, failing on suspicious", Lockfile{ForReview: []check.Finding{leftPad}}, check.Suspicious, ExitFinding},
		{"suspicious and not checked, failing on confirmed", Lockfile{ForReview: []check.Finding{leftPad}, Undecided: []lockfile.Package{undecided}}, check.Confirmed, ExitNotChecked},
		{"suspicious and not checked, failing on suspicious", Lockfile{ForReview: []check.Finding{leftPad}, Undecided: []lockfile.Package{undecided}}, check.Suspicious, ExitFinding},
		{"nothing, failing on suspicious", Lockfile{}, check.Suspicious, ExitClear},
	} {
		c.l.Path, c.l.Named, c.l.Checked = "package-lock.json", 2, 2
		r := Report{Lockfiles: []Lockfile{c.l}, FailOn: c.on}
		if got := r.ExitCode(); got != c.want {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.want)
		}
	}
}

func TestRunWithTheSuspiciousList(t *testing.T) {
	lock := strings.ReplaceAll(packageLock, "VERSION", "10.1.1")
	dir := project(t, map[string]string{"package-lock.json": lock})
	run := func(on check.Level, aside *setaside.List) Report {
		return Run(Options{Paths: []string{dir}, Copy: testCopy(t), List: testList(t), FailOn: on, Aside: aside, Today: today})
	}

	r := run(check.Confirmed, nil)
	l := r.Lockfiles[0]
	if len(l.Findings) != 1 || l.Findings[0].Package.Name != "node-ipc" || l.Findings[0].Level != check.Confirmed {
		t.Fatalf("confirmed: %+v", l.Findings)
	}
	if len(l.ForReview) != 1 || l.ForReview[0].Package.Name != "express" || l.ForReview[0].Records[0] != "R-7" {
		t.Fatalf("for review: %+v", l.ForReview)
	}
	if r.ExitCode() != ExitFinding || r.Compromised() != 1 || r.ForReview() != 1 {
		t.Errorf("exit %d, %d compromised, %d for review", r.ExitCode(), r.Compromised(), r.ForReview())
	}

	clean := strings.ReplaceAll(packageLock, "VERSION", "10.1.3")
	only := project(t, map[string]string{"package-lock.json": clean})
	r = Run(Options{Paths: []string{only}, Copy: testCopy(t), List: testList(t), Today: today})
	if r.ExitCode() != ExitClear || r.ForReview() != 1 {
		t.Errorf("for review alone: exit %d, %d for review", r.ExitCode(), r.ForReview())
	}
	r = Run(Options{Paths: []string{only}, Copy: testCopy(t), List: testList(t), FailOn: check.Suspicious, Today: today})
	if r.ExitCode() != ExitFinding {
		t.Errorf("failing on suspicious: exit %d", r.ExitCode())
	}

	aside, err := setaside.Parse([]byte("express@4.19.2\nnote     \"we read the release ourselves\"\nuntil    2027-01-01\n"), today)
	if err != nil {
		t.Fatal(err)
	}
	r = Run(Options{Paths: []string{only}, Copy: testCopy(t), List: testList(t), FailOn: check.Suspicious, Aside: aside, Today: today})
	if l := r.Lockfiles[0]; r.ExitCode() != ExitClear || len(l.ForReview) != 0 || len(l.Aside) != 1 || l.Aside[0].Finding.Level != check.Suspicious || len(r.Unused) != 0 {
		t.Errorf("set aside: exit %d, %+v, unused %v", r.ExitCode(), l, r.Unused)
	}
	if got := text(t, r); !strings.Contains(got, "- express@4.19.2          suspicious, set aside until 2027-01-01\n") {
		t.Errorf("set aside, as printed:\n%s", got)
	}

	later := Run(Options{Paths: []string{only}, Copy: testCopy(t), List: testList(t), FailOn: check.Suspicious, Today: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)})
	if later.ForReview() != 0 || later.ExitCode() != ExitClear {
		t.Errorf("after its last day: %d for review, exit %d", later.ForReview(), later.ExitCode())
	}
}

func TestARunWithNoListSaysSo(t *testing.T) {
	clean := strings.ReplaceAll(packageLock, "VERSION", "10.1.3")
	dir := project(t, map[string]string{"package-lock.json": clean})
	why := "it could not be fetched: no answer"

	r := Run(Options{Paths: []string{dir}, Copy: testCopy(t), ListProblem: why, FailOn: check.Suspicious, Today: today})
	if r.ExitCode() != ExitNotChecked || len(r.NotChecked) != 1 || !strings.Contains(r.NotChecked[0], why) {
		t.Errorf("failing on suspicious with no list: exit %d, %v", r.ExitCode(), r.NotChecked)
	}

	r = Run(Options{Paths: []string{dir}, Copy: testCopy(t), ListProblem: why, Today: today})
	if r.ExitCode() != ExitClear || len(r.NotChecked) != 0 {
		t.Errorf("with no list: exit %d, %v", r.ExitCode(), r.NotChecked)
	}
	before := Run(Options{Paths: []string{dir}, Copy: testCopy(t), Today: today})
	if got, was := text(t, r), text(t, before); got != was {
		t.Errorf("with no list, as printed:\n%s\nbefore there was a list:\n%s", got, was)
	}
}

func TestHookWithAReleaseUnderReview(t *testing.T) {
	r := Report{Lockfiles: []Lockfile{{Path: "package-lock.json", Named: 2, Checked: 2, ForReview: []check.Finding{leftPad}}}}
	var out bytes.Buffer
	if err := Hook(&out, r); err != nil {
		t.Fatal(err)
	}
	if want := "! left-pad@1.3.1 is suspicious, for review: Obfuscated code that starts a shell.\n"; out.String() != want {
		t.Errorf("for review, the commit going ahead: %q, want %q", out.String(), want)
	}

	r.FailOn = check.Suspicious
	out.Reset()
	if err := Hook(&out, r); err != nil {
		t.Fatal(err)
	}
	if want := "✗ left-pad@1.3.1 is suspicious: Obfuscated code that starts a shell.\nNothing was committed.\n"; out.String() != want {
		t.Errorf("failing on suspicious: %q, want %q", out.String(), want)
	}
}

func TestJSONWithLevels(t *testing.T) {
	c := testCopy(t)
	r := Report{
		Lockfiles: []Lockfile{{Path: "package-lock.json", Format: "package-lock.json v3", Named: 3, Checked: 3, Findings: []check.Finding{nodeIPC}, ForReview: []check.Finding{leftPad}}},
		FailOn:    check.Suspicious,
		List:      testList(t),
	}
	var out bytes.Buffer
	if err := JSON(&out, r, c); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Compromised []map[string]any `json:"compromised"`
		ForReview   []map[string]any `json:"for_review"`
		Lockfiles   []map[string]any `json:"lockfiles"`
		List        map[string]any   `json:"suspicious_list"`
		NotRead     *string          `json:"suspicious_list_not_read"`
		FailOn      string           `json:"fail_on"`
		ExitCode    int              `json:"exit_code"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Compromised) != 1 || got.Compromised[0]["level"] != "confirmed" {
		t.Errorf("compromised: %v", got.Compromised)
	}
	if len(got.ForReview) != 1 {
		t.Fatalf("for review: %v", got.ForReview)
	}
	f := got.ForReview[0]
	if f["level"] != "suspicious" || f["name"] != "left-pad" || f["why"] != leftPad.Note || f["under_review_until"] != "2026-12-12" || f["since"] != "2026-11-28" {
		t.Errorf("a release under review: %v", f)
	}
	if records, _ := f["records"].([]any); len(records) != 1 || records[0] != "R-2" {
		t.Errorf("its review: %v", f["records"])
	}
	if _, ok := f["move_to"]; ok {
		t.Errorf("a release under review has nothing to move to: %v", f)
	}
	if got.Lockfiles[0]["for_review"] != float64(1) {
		t.Errorf("the lockfile's count: %v", got.Lockfiles[0])
	}
	if got.List["releases"] != float64(2) || got.List["seq"] != float64(3) || got.NotRead != nil {
		t.Errorf("the list: %v, not read: %v", got.List, got.NotRead)
	}
	if got.FailOn != "suspicious" || got.ExitCode != ExitFinding {
		t.Errorf("fail on %q, exit %d", got.FailOn, got.ExitCode)
	}

	out.Reset()
	if err := JSON(&out, Report{ListProblem: "no answer"}, c); err != nil {
		t.Fatal(err)
	}
	var none map[string]any
	if err := json.Unmarshal(out.Bytes(), &none); err != nil {
		t.Fatal(err)
	}
	if _, ok := none["suspicious_list"]; ok || none["suspicious_list_not_read"] != "no answer" || none["fail_on"] != "confirmed" {
		t.Errorf("with no list: %v", none)
	}
	if fr, ok := none["for_review"].([]any); !ok || len(fr) != 0 {
		t.Errorf("with no list, for_review is an empty list: %v", none["for_review"])
	}
}
