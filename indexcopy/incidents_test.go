package indexcopy

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
)

func incidentEntries() []Entry {
	return []Entry{
		{
			Ecosystem: NPM, Name: "node-ipc",
			Versions: []Flagged{{Version: "12.0.1"}, {Version: "9.1.6"}, {Version: "9.2.2"}, {Version: "9.2.3"}},
			Ranges:   []Range{{From: "10.1.1", To: "10.1.3"}},
			Records:  []string{"GHSA-8gr3-2gjw-jj7g", "GHSA-97m3-w2cp-4xx6", "MAL-2026-3744"},
			Since:    "2022-03-16", Note: "Embedded malicious code.",
			Incidents: []Incident{
				{Since: "2022-03-16", Records: []string{"GHSA-8gr3-2gjw-jj7g", "GHSA-97m3-w2cp-4xx6"}, Versions: []Flagged{{Version: "9.2.2"}}, Ranges: []Range{{From: "10.1.1", To: "10.1.3"}}, Title: "Embedded malicious code in node-ipc"},
				{Since: "2026-05-14", Records: []string{"MAL-2026-3744"}, Versions: []Flagged{{Version: "12.0.1"}, {Version: "9.1.6"}, {Version: "9.2.3"}}},
			},
		},
		{
			Ecosystem: NPM, Name: "@scope/twice", All: true,
			Records: []string{"TEST-0003", "TEST-0004"}, Since: "2025-01-02",
			Incidents: []Incident{
				{Since: "2025-01-02", Records: []string{"TEST-0004"}, All: true, Title: "A title  with two spaces, and one at its end "},
				{Since: "2026-01-02", Records: []string{"TEST-0003"}, All: true},
			},
		},
		{
			Ecosystem: PyPI, Name: "old-then-again",
			Versions: []Flagged{{Version: "2", MoveTo: "2.1"}},
			Ranges:   []Range{{To: "0.1.4", Through: true}},
			Records:  []string{"TEST-0005", "TEST-0006", "TEST-0007"}, Since: "2022-05-24",
			Incidents: []Incident{
				{Since: "2022-05-24", Records: []string{"TEST-0005", "TEST-0007"}, Ranges: []Range{{To: "0.1.4", Through: true}}, Title: "Every release through 0.1.4"},
				{Records: []string{"TEST-0006"}, Versions: []Flagged{{Version: "2", MoveTo: "2.1"}}},
			},
		},
	}
}

func allEntries() []Entry {
	var entries []Entry
	for _, e := range sampleEntries() {
		if e.Name != "node-ipc" {
			entries = append(entries, e)
		}
	}
	return append(entries, incidentEntries()...)
}

func bodyOf(t *testing.T, file []byte) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(file[headerLen:]))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestIncidentsAreWrittenAndRead(t *testing.T) {
	public, private := testKey("a")
	entries := allEntries()
	file := write(t, testHead, entries, private)

	want := "npm\tnode-ipc\t10.1.1..10.1.3,12.0.1,9.1.6,9.2.2,9.2.3\tGHSA-8gr3-2gjw-jj7g,GHSA-97m3-w2cp-4xx6,MAL-2026-3744\t2022-03-16\tEmbedded malicious code." +
		"\t2\t2022-03-16 GHSA-8gr3-2gjw-jj7g,GHSA-97m3-w2cp-4xx6 10.1.1..10.1.3,9.2.2 Embedded malicious code in node-ipc" +
		"\t2026-05-14 MAL-2026-3744 12.0.1,9.1.6,9.2.3 \n"
	body := bodyOf(t, file)
	if !strings.Contains(body, "\n"+want) {
		t.Errorf("node-ipc's line is not\n%q\nin\n%s", want, body)
	}

	if !strings.Contains(body, "\nnpm\t@scope/twice\t*\tTEST-0003,TEST-0004\t2025-01-02\t\t2\t2025-01-02 TEST-0004 * A title  with two spaces, and one at its end \t2026-01-02 TEST-0003 * \n") {
		t.Errorf("@scope/twice's line:\n%s", body)
	}
	if !strings.Contains(body, "\npypi\told-then-again\t..=0.1.4,2>2.1\tTEST-0005,TEST-0006,TEST-0007\t2022-05-24\t\t2\t2022-05-24 TEST-0005,TEST-0007 ..=0.1.4 Every release through 0.1.4\t- TEST-0006 2>2.1 \n") {
		t.Errorf("old-then-again's line:\n%s", body)
	}

	if !strings.Contains(body, "\npypi\tpymocks\t*\tMAL-2022-7426\t2022-06-21\t\n") {
		t.Errorf("an entry with one incident grew:\n%s", body)
	}

	c, err := Open(file, []ed25519.PublicKey{public})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for _, want := range entries {
		got, ok := c.Lookup(want.Ecosystem, want.Name)
		if !ok {
			t.Errorf("%s: not read", want.Name)
			continue
		}
		if !reflect.DeepEqual(got.Incidents, want.Incidents) {
			t.Errorf("%s: incidents read as\n%+v\nwritten as\n%+v", want.Name, got.Incidents, want.Incidents)
		}
	}

	if again := write(t, testHead, append(incidentEntries(), allEntries()[:len(allEntries())-len(incidentEntries())]...), private); !bytes.Equal(file, again) {
		t.Error("the same entries, in another order, gave other bytes")
	}
}

func entryOfBefore(line string) (*Entry, error) {
	fields := strings.Split(line, "\t")
	if len(fields) < 4 {
		return nil, errors.New("fewer fields than an entry has")
	}
	e := &Entry{Ecosystem: fields[0], Name: fields[1]}
	if fields[2] == "*" {
		e.All = true
	} else {
		for _, item := range strings.Split(fields[2], ",") {
			if from, to, stretch := strings.Cut(item, ".."); stretch {
				to, through := strings.CutPrefix(to, "=")
				e.Ranges = append(e.Ranges, Range{From: from, To: to, Through: through})
				continue
			}
			exact, moveTo, _ := strings.Cut(item, ">")
			e.Versions = append(e.Versions, Flagged{Version: exact, MoveTo: moveTo})
		}
	}
	e.Records = strings.Split(fields[3], ",")
	if len(fields) > 4 {
		e.Since = fields[4]
	}
	if len(fields) > 5 {
		e.Note = fields[5]
	}
	if err := e.validate(); err != nil {
		return nil, err
	}
	return e, nil
}

func TestAProgramFromBeforeIncidentsReadsACopyWithThem(t *testing.T) {
	public, private := testKey("a")
	file := write(t, testHead, allEntries(), private)
	c, err := Open(file, []ed25519.PublicKey{public})
	if err != nil {
		t.Fatal(err)
	}
	_, entries, found := strings.Cut(bodyOf(t, file), "\n\n")
	if !found {
		t.Fatal("no entries in the body")
	}
	lines := strings.Split(strings.TrimSuffix(entries, "\n"), "\n")
	if len(lines) != c.Len() {
		t.Fatalf("%d lines for %d entries", len(lines), c.Len())
	}
	withIncidents := 0
	for _, line := range lines {
		old, err := entryOfBefore(line)
		if err != nil {
			t.Errorf("the reader from before refuses %q: %v", line, err)
			continue
		}
		now, ok := c.Lookup(old.Ecosystem, old.Name)
		if !ok {
			t.Errorf("%s: read before, not now", old.Name)
			continue
		}
		if len(now.Incidents) > 0 {
			withIncidents++
		}
		without := *now
		without.Incidents = nil
		if !reflect.DeepEqual(*old, without) {
			t.Errorf("%s: read before as\n%+v\nnow as\n%+v", old.Name, *old, without)
		}
	}
	if withIncidents != len(incidentEntries()) {
		t.Errorf("%d entries with incidents were read, want %d", withIncidents, len(incidentEntries()))
	}
}

func TestTheWriterRefusesIncidentsAReaderWould(t *testing.T) {
	_, private := testKey("a")
	ok := incidentEntries()[0]
	with := func(change func(*Entry)) Entry {
		e := incidentEntries()[0]
		change(&e)
		return e
	}
	moreVersions := make([]Flagged, 0, 40_000)
	for i := range 40_000 {
		moreVersions = append(moreVersions, Flagged{Version: fmt.Sprintf("1.0.%d-%s", i, strings.Repeat("a", 100))})
	}
	cases := map[string]Entry{
		"one incident": with(func(e *Entry) {
			e.Incidents = []Incident{{Since: e.Since, Records: e.Records, Versions: e.Versions, Ranges: e.Ranges}}
		}),
		"more than 64 incidents": with(func(e *Entry) {
			e.All, e.Versions, e.Ranges, e.Records, e.Incidents = true, nil, nil, nil, nil
			for i := range maxIncidents + 1 {
				record := fmt.Sprintf("TEST-%04d", i)
				e.Records = append(e.Records, record)

				e.Incidents = append(e.Incidents, Incident{Since: fmt.Sprintf("2026-%02d-%02d", i/28+1, i%28+1), Records: []string{record}, All: true})
			}
		}),
		"a day that is not one":            with(func(e *Entry) { e.Incidents[1].Since = "2026-02-30" }),
		"a day written another way":        with(func(e *Entry) { e.Incidents[1].Since = "11 May 2026" }),
		"an incident on no record":         with(func(e *Entry) { e.Incidents[1].Records = nil }),
		"an incident's records not sorted": with(func(e *Entry) { e.Incidents[0].Records = []string{"GHSA-97m3-w2cp-4xx6", "GHSA-8gr3-2gjw-jj7g"} }),
		"a record twice in one incident":   with(func(e *Entry) { e.Incidents[1].Records = []string{"MAL-2026-3744", "MAL-2026-3744"} }),

		"a record not the entry's":              with(func(e *Entry) { e.Incidents[1].Records = []string{"MAL-2026-3744", "MAL-2026-9999"} }),
		"an entry record in no incident":        with(func(e *Entry) { e.Records = append(e.Records, "MAL-2026-9999") }),
		"an entry record in two incidents":      with(func(e *Entry) { e.Incidents[1].Records = []string{"GHSA-97m3-w2cp-4xx6", "MAL-2026-3744"} }),
		"an incident that flags nothing":        with(func(e *Entry) { e.Incidents[1].Versions = nil }),
		"an incident that flags all and more":   with(func(e *Entry) { e.Incidents[1].All = true }),
		"an incident with a version not a word": with(func(e *Entry) { e.Incidents[1].Versions[0].Version = "12.0 .1" }),
		"an incident with a stretch backwards":  with(func(e *Entry) { e.Incidents[0].Ranges = []Range{{From: "10.1.3", To: "10.1.1"}} }),
		"a title with a newline":                with(func(e *Entry) { e.Incidents[0].Title = "one\ntwo" }),
		"a title with a tab":                    with(func(e *Entry) { e.Incidents[0].Title = "one\ttwo" }),
		"a title that is not text":              with(func(e *Entry) { e.Incidents[0].Title = "one\x1b[2Jtwo" }),
		"a title too long":                      with(func(e *Entry) { e.Incidents[0].Title = strings.Repeat("a", maxNote+1) }),
		"incidents out of order by day": with(func(e *Entry) {
			e.Incidents[0], e.Incidents[1] = e.Incidents[1], e.Incidents[0]
		}),
		"an incident with no day first": with(func(e *Entry) {
			e.Incidents[0].Since = ""
		}),

		"incidents on one day out of order": with(func(e *Entry) {
			e.Incidents[1].Since = e.Incidents[0].Since
			e.Incidents[0], e.Incidents[1] = e.Incidents[1], e.Incidents[0]
		}),
		"a line longer than a reader takes": with(func(e *Entry) { e.Versions = append(e.Versions, moreVersions...) }),
	}
	if err := Write(io.Discard, testHead, []Entry{ok}, private); err != nil {
		t.Fatalf("the entry the cases start from is refused: %v", err)
	}
	for name, e := range cases {
		var out bytes.Buffer
		if err := Write(&out, testHead, []Entry{e}, private); err == nil {
			t.Errorf("%s: written", name)
		}
		if out.Len() != 0 {
			t.Errorf("%s: refused, and %d bytes written all the same", name, out.Len())
		}
	}

	if err := Write(io.Discard, testHead, []Entry{cases["a line longer than a reader takes"]}, private); err == nil || !strings.Contains(err.Error(), "over the") {
		t.Errorf("a line too long: %v", err)
	}
}

func TestHistory(t *testing.T) {
	e := Entry{
		Ecosystem: NPM, Name: "a", Versions: []Flagged{{Version: "1.0.0", MoveTo: "1.0.1"}}, Ranges: []Range{{From: "2.0.0"}},
		Records: []string{"MAL-1", "GHSA-1"}, Since: "2026-01-02", Note: "A note.",
	}
	want := []Incident{{Since: "2026-01-02", Records: []string{"GHSA-1", "MAL-1"}, Versions: e.Versions, Ranges: e.Ranges, Title: "A note."}}
	if got := e.History(); !reflect.DeepEqual(got, want) {
		t.Errorf("History of an entry with none:\n%+v\nwant\n%+v", got, want)
	}
	if e.Records[0] != "MAL-1" {
		t.Errorf("History sorted the entry's own records: %v", e.Records)
	}
	all := Entry{Ecosystem: PyPI, Name: "b", All: true, Records: []string{"MAL-2"}}
	if got := all.History(); len(got) != 1 || !got[0].All || got[0].Since != "" || got[0].Title != "" {
		t.Errorf("History of an entry flagged whole: %+v", got)
	}

	for _, e := range incidentEntries() {
		if got := e.History(); !reflect.DeepEqual(got, e.Incidents) {
			t.Errorf("%s: History is not its incidents: %+v", e.Name, got)
		}
	}
}

func TestIncidentFlagsAgreeWithTheEntry(t *testing.T) {
	probes := []string{"0.0.1", "0.1.3", "0.1.4", "0.1.4.post1", "1", "1.0", "1.9", "2", "2.0.1", "2.1", "9.1.5", "9.1.6", "9.2.2", "9.2.3", "9.2.4",
		"10.1.0", "10.1.1", "10.1.2", "10.1.2-rc.1", "10.1.3", "12.0.0", "12.0.1", "12.0.2", "99.0.0", "banana", "latest", ""}
	for _, e := range allEntries() {
		versions := append([]string{}, probes...)
		for _, h := range e.History() {
			for _, f := range h.Versions {
				versions = append(versions, f.Version, f.MoveTo)
			}
			for _, r := range h.Ranges {
				versions = append(versions, r.From, r.To)
			}
		}
		flaggedBy := 0
		for _, v := range versions {
			_, flagged := e.Flags(v)
			by := 0
			for _, h := range e.History() {
				if h.Flags(e.Ecosystem, v) {
					by++
				}
			}
			if flagged != (by > 0) {
				t.Errorf("%s %s %q: the entry says flagged %v, and %d incidents flag it", e.Ecosystem, e.Name, v, flagged, by)
			}
			if flagged {
				flaggedBy++
			}
		}
		if flaggedBy == 0 {
			t.Errorf("%s %s: no version probed is flagged, so nothing was compared", e.Ecosystem, e.Name)
		}
	}

	ipc := incidentEntries()[0]
	for v, want := range map[string][2]bool{"9.2.2": {true, false}, "10.1.2": {true, false}, "9.2.3": {false, true}, "12.0.1": {false, true}, "10.1.3": {false, false}} {
		for i, h := range ipc.History() {
			if got := h.Flags(NPM, v); got != want[i] {
				t.Errorf("node-ipc %s, incident %d: flags %v, want %v", v, i+1, got, want[i])
			}
		}
	}
}
