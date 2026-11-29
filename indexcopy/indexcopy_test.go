package indexcopy

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"
)

func testKey(word string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte("indexcopy test key: " + word))
	private := ed25519.NewKeyFromSeed(seed[:])
	return private.Public().(ed25519.PublicKey), private
}

var testHead = Head{Made: time.Date(2026, 11, 26, 21, 30, 0, 0, time.UTC), Seq: 1764192600}

func sampleEntries() []Entry {
	return []Entry{
		{Ecosystem: PyPI, Name: "pymocks", All: true, Records: []string{"MAL-2022-7426"}, Since: "2022-06-21"},

		{Ecosystem: NPM, Name: "node-ipc", Ranges: []Range{{From: "10.1.1", To: "10.1.3"}}, Records: []string{"GHSA-97m3-w2cp-4xx6"}, Since: "2022-03-16", Note: "Embedded malicious code."},

		{Ecosystem: NPM, Name: "ua-parser-js", Versions: []Flagged{{Version: "0.8.0", MoveTo: "0.8.1"}, {Version: "0.7.29", MoveTo: "0.7.30"}, {Version: "1.0.0", MoveTo: "1.0.1"}}, Records: []string{"GHSA-pjwm-rvh2-c87w"}},

		{Ecosystem: NPM, Name: "colors", Versions: []Flagged{{Version: "1.4.44-liberty-2"}}, Ranges: []Range{{From: "1.4.1", To: "1.4.2", Through: true}}, Records: []string{"GHSA-5rqg-jm4f-cqx7"}, Since: "2022-01-10"},

		{Ecosystem: PyPI, Name: "ctx", Ranges: []Range{{From: "0.1.2.post1"}}, Records: []string{"GHSA-67r3-h899-9w95", "PYSEC-2022-199"}},
		{Ecosystem: PyPI, Name: "old-then-fixed", Ranges: []Range{{To: "0.1.4", Through: true}, {From: "2", To: "2.1"}}, Records: []string{"TEST-0002"}},
		{Ecosystem: PyPI, Name: "flask-login", Versions: []Flagged{{Version: "1"}}, Records: []string{"TEST-0001"}},
		{Ecosystem: NPM, Name: "@scope/pkg", All: true, Records: []string{"MAL-2026-0001", "GHSA-xxxx-yyyy-zzzz"}},
	}
}

func write(t *testing.T, head Head, entries []Entry, key ed25519.PrivateKey) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Write(&out, head, entries, key); err != nil {
		t.Fatalf("Write: %v", err)
	}
	return out.Bytes()
}

func TestWhatIsWrittenIsWhatIsRead(t *testing.T) {
	public, private := testKey("a")
	c, err := Open(write(t, testHead, sampleEntries(), private), []ed25519.PublicKey{public})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if c.Len() != 8 || c.Seq != testHead.Seq || !c.Made.Equal(testHead.Made) {
		t.Fatalf("read %d entries, seq %d, made %s", c.Len(), c.Seq, c.Made)
	}

	listed := c.Entries()
	if len(listed) != c.Len() {
		t.Fatalf("%d entries listed of %d", len(listed), c.Len())
	}
	for i, e := range listed {
		if i > 0 && !before(listed[i-1], e) {
			t.Errorf("%s %s is listed after %s %s", listed[i-1].Ecosystem, listed[i-1].Name, e.Ecosystem, e.Name)
		}
		if found, ok := c.Lookup(e.Ecosystem, e.Name); !ok || found != e {
			t.Errorf("%s %s is listed and Lookup does not give it", e.Ecosystem, e.Name)
		}
	}

	cases := []struct {
		ecosystem, name, version string
		flagged                  bool
		moveTo                   string
	}{
		{NPM, "node-ipc", "10.1.1", true, "10.1.3"},
		{NPM, "node-ipc", "10.1.2", true, "10.1.3"},
		{NPM, "node-ipc", "10.1.2-rc.1", true, "10.1.3"},
		{NPM, "node-ipc", "10.1.0", false, ""},
		{NPM, "node-ipc", "10.1.1-rc.1", false, ""},
		{NPM, "node-ipc", "10.1.3", false, ""},

		{NPM, "node-ipc", "10.1.10", false, ""},
		{NPM, "node-ipc", "9.9.9", false, ""},

		{NPM, "node-ipc", "latest", false, ""},
		{NPM, "node-ipc", "10.1", false, ""},

		{NPM, "ua-parser-js", "0.7.29", true, "0.7.30"},
		{NPM, "ua-parser-js", "0.8.0", true, "0.8.1"},
		{NPM, "ua-parser-js", "1.0.0", true, "1.0.1"},
		{NPM, "ua-parser-js", "0.7.30", false, ""},
		{NPM, "ua-parser-js", "0.7.28", false, ""},

		{NPM, "colors", "1.4.1", true, ""},
		{NPM, "colors", "1.4.2", true, ""},
		{NPM, "colors", "1.4.0", false, ""},
		{NPM, "colors", "1.4.3", false, ""},
		{NPM, "colors", "1.4.44-liberty-2", true, ""},
		{NPM, "@scope/pkg", "0.0.1", true, ""},
		{PyPI, "pymocks", "9.9.9", true, ""},

		{PyPI, "ctx", "0.1.2-1", true, ""},
		{PyPI, "ctx", "0.2.2", true, ""},
		{PyPI, "ctx", "0.2.6", true, ""},
		{PyPI, "ctx", "v1.0", true, ""},
		{PyPI, "ctx", "0.1.2", false, ""},
		{PyPI, "ctx", "0.1.2.post1.dev1", false, ""},

		{PyPI, "old-then-fixed", "0.0.1", true, ""},
		{PyPI, "old-then-fixed", "0.1.4", true, ""},
		{PyPI, "old-then-fixed", "0.1.4.post1", false, ""},
		{PyPI, "old-then-fixed", "1.0", false, ""},
		{PyPI, "old-then-fixed", "2.0", true, "2.1"},
		{PyPI, "old-then-fixed", "2.0.9", true, "2.1"},
		{PyPI, "old-then-fixed", "2.1.0", false, ""},
		{PyPI, "old-then-fixed", "2.1rc1", true, "2.1"},

		{PyPI, "Flask_Login", "1.0.0", true, ""},
		{PyPI, "flask.login", "v1.0", true, ""},
		{PyPI, "flask-login", "1.0.1", false, ""},
	}
	for _, tc := range cases {
		e, ok := c.Lookup(tc.ecosystem, tc.name)
		if !ok {
			t.Errorf("%s %s: no entry", tc.ecosystem, tc.name)
			continue
		}
		moveTo, flagged := e.Flags(tc.version)
		if flagged != tc.flagged || moveTo != tc.moveTo {
			t.Errorf("%s %s@%s: flagged %v move to %q, want %v %q", tc.ecosystem, tc.name, tc.version, flagged, moveTo, tc.flagged, tc.moveTo)
		}
	}

	if _, ok := c.Lookup(NPM, "Node-IPC"); ok {
		t.Error("npm: a name in another case was taken for the same package")
	}

	if _, ok := c.Lookup(PyPI, "node-ipc"); ok {
		t.Error("an npm entry answered for PyPI")
	}
	if _, ok := c.Lookup(NPM, "left-pad"); ok {
		t.Error("an entry for a package the copy does not have")
	}
	e, _ := c.Lookup(NPM, "@scope/pkg")
	if len(e.Records) != 2 || e.Records[0] != "MAL-2026-0001" {
		t.Errorf("records: %v", e.Records)
	}
	e, _ = c.Lookup(NPM, "node-ipc")
	if e.Since != "2022-03-16" || e.Note != "Embedded malicious code." {
		t.Errorf("since %q note %q", e.Since, e.Note)
	}
}

func TestTheSameEntriesGiveTheSameBytes(t *testing.T) {
	_, private := testKey("a")
	entries := sampleEntries()
	first := write(t, testHead, entries, private)
	reversed := make([]Entry, len(entries))
	for i, e := range entries {
		reversed[len(entries)-1-i] = e
	}
	if !bytes.Equal(first, write(t, testHead, reversed, private)) {
		t.Fatal("the order the entries came in changed the copy")
	}
	if !bytes.Equal(first, write(t, testHead, entries, private)) {
		t.Fatal("writing twice gave two different copies")
	}
}

func TestAChangedCopyIsRefused(t *testing.T) {
	public, private := testKey("a")
	good := write(t, testHead, sampleEntries(), private)
	trusted := []ed25519.PublicKey{public}
	if _, err := Open(good, trusted); err != nil {
		t.Fatalf("the unchanged copy: %v", err)
	}

	for i := range good {
		bad := bytes.Clone(good)
		bad[i] ^= 0x01
		if _, err := Open(bad, trusted); !errors.Is(err, ErrSignature) {
			t.Fatalf("byte %d changed: %v, want ErrSignature", i, err)
		}
	}

	for _, n := range []int{0, 1, len(magic), headerLen - 1, headerLen, headerLen + 1, len(good) - 1} {
		if _, err := Open(good[:n], trusted); !errors.Is(err, ErrSignature) {
			t.Errorf("cut to %d bytes: %v, want ErrSignature", n, err)
		}
	}
	if _, err := Open(append(bytes.Clone(good), 0), trusted); !errors.Is(err, ErrSignature) {
		t.Errorf("a byte added: %v, want ErrSignature", err)
	}
	if _, err := Open(nil, trusted); !errors.Is(err, ErrSignature) {
		t.Errorf("nothing at all: %v, want ErrSignature", err)
	}
}

func TestOnlyATrustedKeyCounts(t *testing.T) {
	publicA, privateA := testKey("a")
	publicB, privateB := testKey("b")
	byA := write(t, testHead, sampleEntries(), privateA)
	byB := write(t, testHead, sampleEntries(), privateB)

	if _, err := Open(byB, []ed25519.PublicKey{publicA}); !errors.Is(err, ErrSignature) {
		t.Errorf("signed by a key that is not trusted: %v, want ErrSignature", err)
	}
	if _, err := Open(byA, nil); !errors.Is(err, ErrSignature) {
		t.Errorf("no key trusted at all: %v, want ErrSignature", err)
	}

	both := []ed25519.PublicKey{publicA, publicB}
	for name, data := range map[string][]byte{"a": byA, "b": byB} {
		if _, err := Open(data, both); err != nil {
			t.Errorf("signed by %s, both trusted: %v", name, err)
		}
	}

	forged := bytes.Clone(byA)
	id := KeyID(publicB)
	copy(forged[len(magic):], id[:])
	if _, err := Open(forged, both); !errors.Is(err, ErrSignature) {
		t.Errorf("a key id swapped: %v, want ErrSignature", err)
	}

	if _, err := Open(byA, []ed25519.PublicKey{{1, 2, 3}, publicA}); err != nil {
		t.Errorf("a short key in the list: %v", err)
	}
}

func TestTheWriterRefusesWhatAReaderWould(t *testing.T) {
	_, private := testKey("a")
	ok := Entry{Ecosystem: NPM, Name: "a", All: true, Records: []string{"MAL-1"}}
	with := func(change func(*Entry)) []Entry { e := ok; change(&e); return []Entry{e} }

	cases := map[string]struct {
		head    Head
		entries []Entry
		key     ed25519.PrivateKey
	}{
		"no sequence number":                {Head{Made: testHead.Made}, []Entry{ok}, private},
		"no time":                           {Head{Seq: 1}, []Entry{ok}, private},
		"no key":                            {testHead, []Entry{ok}, nil},
		"an ecosystem it does not know":     {testHead, with(func(e *Entry) { e.Ecosystem = "cargo" }), private},
		"an empty name":                     {testHead, with(func(e *Entry) { e.Name = "" }), private},
		"a name with a space":               {testHead, with(func(e *Entry) { e.Name = "a b" }), private},
		"a name with a tab":                 {testHead, with(func(e *Entry) { e.Name = "a\tb" }), private},
		"a name with an escape":             {testHead, with(func(e *Entry) { e.Name = "a\x1b[31m" }), private},
		"a name that is not ASCII":          {testHead, with(func(e *Entry) { e.Name = "pаckage" }), private},
		"a name too long":                   {testHead, with(func(e *Entry) { e.Name = strings.Repeat("a", maxName+1) }), private},
		"a PyPI name not folded":            {testHead, with(func(e *Entry) { e.Ecosystem = PyPI; e.Name = "Flask_Login" }), private},
		"every version and a list":          {testHead, with(func(e *Entry) { e.Versions = []Flagged{{Version: "1.0.0"}} }), private},
		"neither":                           {testHead, with(func(e *Entry) { e.All = false }), private},
		"every version and a stretch":       {testHead, with(func(e *Entry) { e.Ranges = []Range{{From: "1.0.0"}} }), private},
		"a stretch with neither end":        {testHead, with(func(e *Entry) { e.All = false; e.Ranges = []Range{{}} }), private},
		"a stretch through no end":          {testHead, with(func(e *Entry) { e.All = false; e.Ranges = []Range{{From: "1.0.0", Through: true}} }), private},
		"a stretch that runs backwards":     {testHead, with(func(e *Entry) { e.All = false; e.Ranges = []Range{{From: "2.0.0", To: "1.0.0"}} }), private},
		"a stretch that holds nothing":      {testHead, with(func(e *Entry) { e.All = false; e.Ranges = []Range{{From: "1.0.0", To: "1.0.0"}} }), private},
		"a stretch ending in no version":    {testHead, with(func(e *Entry) { e.All = false; e.Ranges = []Range{{From: "1.0.0", To: "latest"}} }), private},
		"a stretch end with two dots":       {testHead, with(func(e *Entry) { e.All = false; e.Ranges = []Range{{From: "1..0"}} }), private},
		"a stretch end with an equals sign": {testHead, with(func(e *Entry) { e.All = false; e.Ranges = []Range{{To: "=1.0.0"}} }), private},
		"a PyPI stretch end not folded":     {testHead, with(func(e *Entry) { e.Ecosystem = PyPI; e.All = false; e.Ranges = []Range{{From: "1.0.0"}} }), private},
		"a version with two dots":           {testHead, with(func(e *Entry) { e.All = false; e.Versions = []Flagged{{Version: "1..2"}} }), private},
		"a move-to with two dots":           {testHead, with(func(e *Entry) { e.All = false; e.Versions = []Flagged{{Version: "1.0.0", MoveTo: "1..2"}} }), private},
		"a version with a comma":            {testHead, with(func(e *Entry) { e.All = false; e.Versions = []Flagged{{Version: "1,2"}} }), private},
		"a version with the arrow":          {testHead, with(func(e *Entry) { e.All = false; e.Versions = []Flagged{{Version: "1>2"}} }), private},
		"a version that is the star":        {testHead, with(func(e *Entry) { e.All = false; e.Versions = []Flagged{{Version: "*"}} }), private},
		"a version twice": {testHead, with(func(e *Entry) {
			e.All = false
			e.Versions = []Flagged{{Version: "1.0.0"}, {Version: "1.0.0", MoveTo: "1.0.1"}}
		}), private},
		"a PyPI version not folded": {testHead, with(func(e *Entry) { e.Ecosystem = PyPI; e.All = false; e.Versions = []Flagged{{Version: "1.0.0"}} }), private},
		"a move-to with a newline":  {testHead, with(func(e *Entry) { e.All = false; e.Versions = []Flagged{{Version: "1.0.0", MoveTo: "1.0.1\n"}} }), private},
		"no record":                 {testHead, with(func(e *Entry) { e.Records = nil }), private},
		"a record with a comma":     {testHead, with(func(e *Entry) { e.Records = []string{"A,B"} }), private},
		"a day that is not one":     {testHead, with(func(e *Entry) { e.Since = "2022-13-45" }), private},
		"a note with a newline":     {testHead, with(func(e *Entry) { e.Note = "one\ntwo" }), private},
		"a note with a tab":         {testHead, with(func(e *Entry) { e.Note = "one\ttwo" }), private},
		"a note too long":           {testHead, with(func(e *Entry) { e.Note = strings.Repeat("a", maxNote+1) }), private},
		"the same package twice":    {testHead, []Entry{ok, ok}, private},
	}
	for name, tc := range cases {
		var out bytes.Buffer
		if err := Write(&out, tc.head, tc.entries, tc.key); err == nil {
			t.Errorf("%s: written", name)
		}
		if out.Len() != 0 {
			t.Errorf("%s: refused, and %d bytes written all the same", name, out.Len())
		}
	}
}

func seal(t *testing.T, body string, key ed25519.PrivateKey) []byte {
	t.Helper()
	var payload bytes.Buffer
	zw, err := gzip.NewWriterLevel(&payload, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	id := KeyID(key.Public().(ed25519.PublicKey))
	out := append([]byte(magic), id[:]...)
	out = append(out, ed25519.Sign(key, theCopy.signed(payload.Bytes()))...)
	return append(out, payload.Bytes()...)
}

func TestASignedBodyIsStillReadWithCare(t *testing.T) {
	public, private := testKey("a")
	trusted := []ed25519.PublicKey{public}
	head := "blackmere index copy\t1\nmade\t2026-11-26T21:30:00Z\nseq\t7\n"

	good := head + "entries\t2\n\nnpm\ta\t*\tMAL-1\t\t\nnpm\tb\t1.0.0>1.0.1\tGHSA-1\t2026-01-02\tA note.\n"
	c, err := Open(seal(t, good, private), trusted)
	if err != nil || c.Len() != 2 || c.Seq != 7 {
		t.Fatalf("a good body: %v", err)
	}

	later := head + "entries\t1\nsomething new\tvalue\n\nnpm\ta\t*\tMAL-1,MAL-2\t\t\t2\t- MAL-1 * \t- MAL-2 * one\tfirst seen by us\tmore\n"
	if c, err := Open(seal(t, later, private), trusted); err != nil || c.Len() != 1 {
		t.Errorf("a body with a field and a head line this program does not know: %v", err)
	}

	bad := map[string]string{
		"empty":                              "",
		"not a copy":                         "hello\n",
		"a form this program is too old for": "blackmere index copy\t2\nmade\t2026-11-26T21:30:00Z\nseq\t7\nentries\t0\n\n",
		"no time":                            "blackmere index copy\t1\nseq\t7\nentries\t0\n\n",
		"a time that is not one":             "blackmere index copy\t1\nmade\tyesterday\nseq\t7\nentries\t0\n\n",
		"the time that means no time":        "blackmere index copy\t1\nmade\t0001-01-01T00:00:00Z\nseq\t7\nentries\t0\n\n",
		"a time with one digit for the hour": "blackmere index copy\t1\nmade\t2026-11-26T2:30:00Z\nseq\t7\nentries\t0\n\n",
		"a time not in UTC":                  "blackmere index copy\t1\nmade\t2026-11-26T22:30:00+01:00\nseq\t7\nentries\t0\n\n",
		"a time finer than a second":         "blackmere index copy\t1\nmade\t2026-11-26T21:30:00.5Z\nseq\t7\nentries\t0\n\n",
		"no sequence number":                 "blackmere index copy\t1\nmade\t2026-11-26T21:30:00Z\nentries\t0\n\n",
		"sequence number zero":               "blackmere index copy\t1\nmade\t2026-11-26T21:30:00Z\nseq\t0\nentries\t0\n\n",
		"a sequence number with letters":     "blackmere index copy\t1\nmade\t2026-11-26T21:30:00Z\nseq\t7x\nentries\t0\n\n",
		"no count":                           head + "\n",
		"a count with letters":               head + "entries\t2x\n\n",
		"fewer entries than it says":         head + "entries\t3\n\nnpm\ta\t*\tMAL-1\n",
		"a count the body could never hold":  head + "entries\t777770000\n\n",
		"more entries than it says":          head + "entries\t1\n\nnpm\ta\t*\tMAL-1\nnpm\tb\t*\tMAL-2\n",
		"out of order":                       head + "entries\t2\n\nnpm\tb\t*\tMAL-2\nnpm\ta\t*\tMAL-1\n",
		"the same package twice":             head + "entries\t2\n\nnpm\ta\t*\tMAL-1\nnpm\ta\t*\tMAL-2\n",
		"too few fields":                     head + "entries\t1\n\nnpm\ta\t*\n",
		"an entry that is not valid":         head + "entries\t1\n\ncargo\ta\t*\tMAL-1\n",
		"a name with an escape":              head + "entries\t1\n\nnpm\ta\x1b[2J\t*\tMAL-1\n",
		"no versions at all":                 head + "entries\t1\n\nnpm\ta\t\tMAL-1\n",

		"a seventh field that is not a count":   head + "entries\t1\n\nnpm\ta\t*\tMAL-1\t\t\tfirst seen by us\tmore\n",
		"a count of one incident":               head + "entries\t1\n\nnpm\ta\t*\tMAL-1\t\t\t1\t- MAL-1 * \n",
		"a count over 64":                       head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2\t\t\t65\t- MAL-1 * \t- MAL-2 * \n",
		"a count written with a nought":         head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2\t\t\t02\t- MAL-1 * \t- MAL-2 * \n",
		"a count that is empty":                 head + "entries\t1\n\nnpm\ta\t*\tMAL-1\t\t\t\n",
		"fewer incidents than the count":        head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2,MAL-3\t\t\t3\t- MAL-1 * \t- MAL-2 * \n",
		"an incident with no title part":        head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2\t\t\t2\t- MAL-1 *\t- MAL-2 * \n",
		"an incident with an empty day":         head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2\t\t\t2\t MAL-1 * \t- MAL-2 * \n",
		"an incident on a day that is not one":  head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2\t\t\t2\t2022-02-30 MAL-1 * \t- MAL-2 * \n",
		"an incident that flags nothing":        head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2\t\t\t2\t- MAL-1  \t- MAL-2 * \n",
		"an incident record not the entry's":    head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2\t\t\t2\t- MAL-1 * \t- MAL-2,MAL-3 * \n",
		"a count of nought":                     head + "entries\t1\n\nnpm\ta\t*\tMAL-1\t\t\t0\n",
		"a count below nought":                  head + "entries\t1\n\nnpm\ta\t*\tMAL-1\t\t\t-1\t- MAL-1 * \n",
		"an entry record in no incident":        head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2,MAL-3\t\t\t2\t- MAL-1 * \t- MAL-2 * \n",
		"an entry record in two incidents":      head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2\t\t\t2\t- MAL-1 * \t- MAL-1,MAL-2 * \n",
		"an incident's records not sorted":      head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2,MAL-3\t\t\t2\t- MAL-2,MAL-1 * \t- MAL-3 * \n",
		"incidents out of order by day":         head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2\t\t\t2\t2026-01-02 MAL-1 * \t2026-01-01 MAL-2 * \n",
		"an incident with no day before a day":  head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2\t\t\t2\t- MAL-1 * \t2026-01-01 MAL-2 * \n",
		"incidents on one day out of order":     head + "entries\t1\n\nnpm\ta\t*\tMAL-1,MAL-2\t\t\t2\t2026-01-01 MAL-2 * \t2026-01-01 MAL-1 * \n",
		"an incident with a version not folded": head + "entries\t1\n\npypi\ta\t1\tMAL-1,MAL-2\t\t\t2\t- MAL-1 1.0 \t- MAL-2 1 \n",
	}
	for name, body := range bad {
		if _, err := Open(seal(t, body, private), trusted); err == nil {
			t.Errorf("%s: read", name)
		} else if errors.Is(err, ErrSignature) {
			t.Errorf("%s: refused as unsigned, and it is signed: the reader was never reached", name)
		}
	}

	_, err = Open(seal(t, bad["a form this program is too old for"], private), trusted)
	if err == nil || !strings.Contains(err.Error(), "a newer one can") {
		t.Errorf("a newer form: %v", err)
	}
}

func TestCanonName(t *testing.T) {
	cases := []struct{ ecosystem, in, want string }{
		{PyPI, "Flask_Login", "flask-login"},
		{PyPI, "zope.interface", "zope-interface"},
		{PyPI, "a--b__c..d-_.e", "a-b-c-d-e"},
		{PyPI, "REQUESTS", "requests"},
		{PyPI, "ctx", "ctx"},

		{PyPI, "-name", "-name"},
		{PyPI, "name-", "name-"},
		{PyPI, "__name", "-name"},
		{PyPI, "", ""},

		{NPM, "JSONStream", "JSONStream"},
		{NPM, "@Scope/Pkg_Name.js", "@Scope/Pkg_Name.js"},
		{NPM, "node-ipc", "node-ipc"},
	}
	for _, tc := range cases {
		if got := CanonName(tc.ecosystem, tc.in); got != tc.want {
			t.Errorf("CanonName(%s, %q) = %q, want %q", tc.ecosystem, tc.in, got, tc.want)
		}
	}
}

func TestKeyID(t *testing.T) {
	a, _ := testKey("a")
	b, _ := testKey("b")
	if KeyID(a) == KeyID(b) {
		t.Error("two keys, one id")
	}
	if KeyID(a) != KeyID(a) {
		t.Error("one key, two ids")
	}
}
