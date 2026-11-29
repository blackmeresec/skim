package web

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"blackmere.dev/skim/indexcopy"
)

func logEngine(t testing.TB) *Engine {
	t.Helper()
	key := testKey("log")
	entries := []indexcopy.Entry{
		{
			Ecosystem: indexcopy.NPM, Name: "node-ipc",
			Versions: []indexcopy.Flagged{{Version: "12.0.1"}, {Version: "9.2.2"}},
			Ranges:   []indexcopy.Range{{From: "10.1.1", To: "10.1.3"}},
			Records:  []string{"GHSA-97m3-w2cp-4xx6", "MAL-2026-3744"},
			Since:    "2022-03-16", Note: "Embedded malicious code.",
			Incidents: []indexcopy.Incident{
				{Since: "2022-03-16", Records: []string{"GHSA-97m3-w2cp-4xx6"}, Versions: []indexcopy.Flagged{{Version: "9.2.2"}}, Ranges: []indexcopy.Range{{From: "10.1.1", To: "10.1.3"}}, Title: "Embedded malicious code in node-ipc"},
				{Since: "2026-05-14", Records: []string{"MAL-2026-3744"}, Versions: []indexcopy.Flagged{{Version: "12.0.1"}}},
			},
		},
		{Ecosystem: indexcopy.NPM, Name: "zz-typosquat", All: true, Records: []string{"MAL-2026-9001"}, Since: "2026-05-14"},
		{Ecosystem: indexcopy.PyPI, Name: "aa-typosquat", All: true, Records: []string{"MAL-2026-9002"}, Since: "2026-05-14"},
		{Ecosystem: indexcopy.PyPI, Name: "mistralai", Versions: []indexcopy.Flagged{{Version: "2.4.6"}}, Records: []string{"GHSA-wx9m-wx4f-4cmg", "MAL-2026-3608"}, Since: "2026-05-12", Note: "A release with code that was not the project's."},
		{Ecosystem: indexcopy.PyPI, Name: "flask-login", Versions: []indexcopy.Flagged{{Version: "1"}}, Records: []string{"TEST-0001"}},
	}
	e, err := Open(copyOf(t, testHead, entries, key), public(key))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRecent(t *testing.T) {
	e := logEngine(t)
	log, err := e.Recent(MaxRecentIncidents, MaxRecentDays)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range log.Incidents {
		got = append(got, l.Since+" "+l.Ecosystem+" "+l.Name+" "+strings.Join(l.Records, ","))
	}
	want := []string{
		"2026-05-14 npm node-ipc MAL-2026-3744",
		"2026-05-14 npm zz-typosquat MAL-2026-9001",
		"2026-05-14 pypi aa-typosquat MAL-2026-9002",
		"2026-05-12 pypi mistralai GHSA-wx9m-wx4f-4cmg,MAL-2026-3608",
		"2022-03-16 npm node-ipc GHSA-97m3-w2cp-4xx6",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the log:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	wantDays := []Day{{Day: "2026-05-14", Incidents: 3}, {Day: "2026-05-12", Incidents: 1}, {Day: "2022-03-16", Incidents: 1}}
	if !reflect.DeepEqual(log.Days, wantDays) {
		t.Errorf("the days: %+v, want %+v", log.Days, wantDays)
	}

	if first := log.Incidents[0].Flagged; !reflect.DeepEqual(first, &Flagged{Versions: []FlaggedVersion{{Version: "12.0.1"}}}) {
		t.Errorf("node-ipc's incident of 2026 flags %+v", first)
	}
	if last := log.Incidents[4]; last.Title != "Embedded malicious code in node-ipc" || !reflect.DeepEqual(last.Flagged.Stretches, []Stretch{{From: "10.1.1", To: "10.1.3"}}) {
		t.Errorf("node-ipc's incident of 2022: %+v", last)
	}

	if m := log.Incidents[3]; m.Title != "A release with code that was not the project's." {
		t.Errorf("mistralai's title: %q", m.Title)
	}
}

func TestRecentGivesNoMoreThanAsked(t *testing.T) {
	e := logEngine(t)
	log, err := e.Recent(2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(log.Incidents) != 2 || log.Incidents[1].Name != "zz-typosquat" {
		t.Errorf("two incidents asked: %+v", log.Incidents)
	}
	if !reflect.DeepEqual(log.Days, []Day{{Day: "2026-05-14", Incidents: 3}}) {
		t.Errorf("one day asked: %+v", log.Days)
	}

	log, err = e.Recent(1, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(log.Incidents) != 1 || len(log.Days) != 3 {
		t.Errorf("one incident and three days asked: %d incidents, %d days", len(log.Incidents), len(log.Days))
	}

	log, err = e.Recent(5, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(log.Incidents) != 5 || !reflect.DeepEqual(log.Days, []Day{{Day: "2026-05-14", Incidents: 3}}) {
		t.Errorf("five incidents and one day asked: %d incidents, days %+v", len(log.Incidents), log.Days)
	}
}

func TestRecentOfACopyWithNoDays(t *testing.T) {
	key := testKey("log")
	entries := []indexcopy.Entry{{Ecosystem: indexcopy.PyPI, Name: "flask-login", Versions: []indexcopy.Flagged{{Version: "1"}}, Records: []string{"TEST-0001"}}}
	e, err := Open(copyOf(t, testHead, entries, key), public(key))
	if err != nil {
		t.Fatal(err)
	}
	log, err := e.Recent(10, 10)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(log)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"incidents":[],"days":[]}` {
		t.Errorf("an empty log: %s", got)
	}
}

func TestRecentRefusesWhatCannotBeAsked(t *testing.T) {
	e := logEngine(t)
	for _, asked := range [][2]int{{0, 1}, {-1, 1}, {MaxRecentIncidents + 1, 1}, {1, 0}, {1, -7}, {1, MaxRecentDays + 1}} {
		if log, err := e.Recent(asked[0], asked[1]); err == nil {
			t.Errorf("%d incidents and %d days were given: %+v", asked[0], asked[1], log)
		}
	}
}

func TestRecentJSON(t *testing.T) {
	page := NewPage(public(testKey("log")))
	if got := page.Recent(2, 2); got != `{"ok":false,"error":"`+errNoCopy+`"}` {
		t.Errorf("before a copy is open: %s", got)
	}
	key := testKey("log")
	entries := []indexcopy.Entry{
		{Ecosystem: indexcopy.NPM, Name: "zz-typosquat", All: true, Records: []string{"MAL-2026-9001"}, Since: "2026-05-14"},
		{Ecosystem: indexcopy.PyPI, Name: "mistralai", Versions: []indexcopy.Flagged{{Version: "2.4.6", MoveTo: "2.4.7"}}, Records: []string{"GHSA-wx9m-wx4f-4cmg"}, Since: "2026-05-12", Note: "A release with code that was not the project's."},
	}
	if got := page.Open(copyOf(t, testHead, entries, key)); !strings.HasPrefix(got, `{"ok":true,`) {
		t.Fatalf("the copy: %s", got)
	}
	want := `{"ok":true,"recent":{"incidents":[` +
		`{"ecosystem":"npm","name":"zz-typosquat","since":"2026-05-14","records":["MAL-2026-9001"],"flagged":{"all":true}},` +
		`{"ecosystem":"pypi","name":"mistralai","since":"2026-05-12","records":["GHSA-wx9m-wx4f-4cmg"],"title":"A release with code that was not the project's.","flagged":{"versions":[{"version":"2.4.6","move_to":"2.4.7"}]}}` +
		`],"days":[{"day":"2026-05-14","incidents":1},{"day":"2026-05-12","incidents":1}]}}`
	if got := page.Recent(2, 2); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := page.Recent(0, 2); !strings.HasPrefix(got, `{"ok":false,"error":"the log gives from 1 to 500 incidents at once`) {
		t.Errorf("no incidents asked: %s", got)
	}
}
