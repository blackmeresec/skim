package indexcopy

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"
)

var listHead = Head{Made: time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC), Seq: 1764406800}

func sampleSuspects() []Suspect {
	return []Suspect{
		{Ecosystem: PyPI, Name: "flask-login", Version: "2rc1", Review: "BLACKMERE-WATCH-pypi-1", Flagged: "2026-11-28", Until: "2026-12-12", Note: "Reads the environment and sends it to a new address."},
		{Ecosystem: NPM, Name: "left-pad", Version: "1.3.1", Review: "BLACKMERE-WATCH-npm-2", Flagged: "2026-11-29", Until: "2026-12-01", Note: "Obfuscated code that starts a shell, new in this release."},
		{Ecosystem: NPM, Name: "left-pad", Version: "1.3.0", Review: "BLACKMERE-WATCH-npm-1", Flagged: "2026-11-28", Until: "2026-12-12", Note: "A dependency first published two days before."},
	}
}

func writeList(t *testing.T, head Head, suspects []Suspect, key ed25519.PrivateKey) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := WriteSuspicious(&out, head, suspects, key); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func sealList(t *testing.T, body string, key ed25519.PrivateKey) []byte {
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
	out = append(out, ed25519.Sign(key, theList.signed(payload.Bytes()))...)
	return append(out, payload.Bytes()...)
}

func day(s string) time.Time {
	d, err := time.Parse("2006-01-02 15:04", s)
	if err != nil {
		panic(err)
	}
	return d
}

func TestAListIsReadBackAsWritten(t *testing.T) {
	public, private := testKey("list")
	data := writeList(t, listHead, sampleSuspects(), private)
	if again := writeList(t, listHead, sampleSuspects(), private); !bytes.Equal(data, again) {
		t.Fatal("the same releases gave different bytes")
	}
	l, err := OpenSuspicious(data, []ed25519.PublicKey{public})
	if err != nil {
		t.Fatal(err)
	}
	if l.Len() != 3 || l.Seq != listHead.Seq || !l.Made.Equal(listHead.Made) {
		t.Fatalf("read back: %d releases, seq %d, made %v", l.Len(), l.Seq, l.Made)
	}
	var order []string
	for _, s := range l.Suspects() {
		order = append(order, s.Ecosystem+" "+s.Name+" "+s.Version)
	}
	if got, want := strings.Join(order, "; "), "npm left-pad 1.3.0; npm left-pad 1.3.1; pypi flask-login 2rc1"; got != want {
		t.Fatalf("order: %s, want %s", got, want)
	}
}

func TestALookupComparesAsTheEcosystemDoes(t *testing.T) {
	public, private := testKey("list")
	l, err := OpenSuspicious(writeList(t, listHead, sampleSuspects(), private), []ed25519.PublicKey{public})
	if err != nil {
		t.Fatal(err)
	}
	today := day("2026-11-30 12:00")
	for _, c := range []struct {
		ecosystem, name, version string
		want                     string
	}{
		{NPM, "left-pad", "1.3.0", "BLACKMERE-WATCH-npm-1"},
		{NPM, "left-pad", "1.3.1", "BLACKMERE-WATCH-npm-2"},
		{NPM, "left-pad", "1.3.2", ""},
		{NPM, "Left-Pad", "1.3.0", ""},
		{PyPI, "Flask_Login", "2.0.0RC1", "BLACKMERE-WATCH-pypi-1"},
		{PyPI, "flask.login", "2.0.0-rc.1", "BLACKMERE-WATCH-pypi-1"},
		{PyPI, "flask-login", "2.0.0", ""},
		{NPM, "flask-login", "2.0.0rc1", ""},
	} {
		s, ok := l.Lookup(c.ecosystem, c.name, c.version, today)
		got := ""
		if ok {
			got = s.Review
		}
		if got != c.want {
			t.Errorf("%s %s %s: %q, want %q", c.ecosystem, c.name, c.version, got, c.want)
		}
	}
}

func TestAReleaseLeavesTheListAfterItsLastDay(t *testing.T) {
	public, private := testKey("list")
	l, err := OpenSuspicious(writeList(t, listHead, sampleSuspects(), private), []ed25519.PublicKey{public})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		when string
		want bool
	}{
		{"2026-11-28 00:00", true},
		{"2026-12-01 00:00", true},
		{"2026-12-01 23:59", true},
		{"2026-12-02 00:00", false},
		{"2027-06-01 00:00", false},
	} {
		if _, ok := l.Lookup(NPM, "left-pad", "1.3.1", day(c.when)); ok != c.want {
			t.Errorf("on %s: on the list %v, want %v", c.when, ok, c.want)
		}
	}

	east := time.FixedZone("UTC+10", 10*3600)
	if _, ok := l.Lookup(NPM, "left-pad", "1.3.1", time.Date(2026, 12, 2, 9, 0, 0, 0, east)); !ok {
		t.Error("09:00 on 2 December at UTC+10 is 1 December in UTC, the release's last day")
	}
}

func TestTheListAndTheCopyCannotPassForEachOther(t *testing.T) {
	public, private := testKey("list")
	trusted := []ed25519.PublicKey{public}
	list := writeList(t, listHead, sampleSuspects(), private)
	var c bytes.Buffer
	if err := Write(&c, testHead, sampleEntries(), private); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(list, trusted); !errors.Is(err, ErrSignature) {
		t.Errorf("a list opened as the copy: %v, want ErrSignature", err)
	}
	if _, err := OpenSuspicious(c.Bytes(), trusted); !errors.Is(err, ErrSuspiciousSignature) {
		t.Errorf("the copy opened as a list: %v, want ErrSuspiciousSignature", err)
	}

	body := "blackmere suspicious list\t1\nmade\t2026-11-29T09:00:00Z\nseq\t1\nentries\t0\n\n"
	if _, err := OpenSuspicious(seal(t, body, private), trusted); !errors.Is(err, ErrSuspiciousSignature) {
		t.Errorf("signed as a copy: %v, want ErrSuspiciousSignature", err)
	}
	_, other := testKey("another")
	if _, err := OpenSuspicious(writeList(t, listHead, sampleSuspects(), other), trusted); !errors.Is(err, ErrSuspiciousSignature) {
		t.Errorf("signed by a key not trusted: %v, want ErrSuspiciousSignature", err)
	}
	for i := range list {
		bad := bytes.Clone(list)
		bad[i] ^= 0x01
		if _, err := OpenSuspicious(bad, trusted); !errors.Is(err, ErrSuspiciousSignature) {
			t.Fatalf("byte %d changed: %v, want ErrSuspiciousSignature", i, err)
		}
	}
}

func TestTheWriterRefusesWhatAReaderWouldRefuse(t *testing.T) {
	_, private := testKey("list")
	good := sampleSuspects()[1]
	for _, c := range []struct {
		name   string
		change func(*Suspect)
		want   string
	}{
		{"fifteen days", func(s *Suspect) { s.Until = "2026-12-14" }, "more than 14 days"},
		{"ends before it was flagged", func(s *Suspect) { s.Until = "2026-11-28" }, "before it was flagged"},
		{"a day spelled otherwise", func(s *Suspect) { s.Flagged = "2026-11-9" }, "not a day"},
		{"no note", func(s *Suspect) { s.Note = "" }, "says why"},
		{"a note of two lines", func(s *Suspect) { s.Note = "one\ntwo" }, "not text"},
		{"a stretch for a version", func(s *Suspect) { s.Version = "1.0.0..2.0.0" }, "two dots"},
		{"a version to move to", func(s *Suspect) { s.Version = "1.3.1>1.3.2" }, "may not have"},
		{"a name not folded", func(s *Suspect) { s.Ecosystem, s.Name, s.Version = PyPI, "Flask_Login", "1.0" }, "not written the way"},
		{"two reviews", func(s *Suspect) { s.Review = "A,B" }, "may not have"},
		{"no review", func(s *Suspect) { s.Review = "" }, "empty"},
		{"another ecosystem", func(s *Suspect) { s.Ecosystem = "cargo" }, "neither"},
	} {
		s := good
		c.change(&s)
		var out bytes.Buffer
		err := WriteSuspicious(&out, listHead, []Suspect{s}, private)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error saying %q", c.name, err, c.want)
		}
	}
	var out bytes.Buffer
	twice := []Suspect{good, good}
	if err := WriteSuspicious(&out, listHead, twice, private); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("the same release twice: %v", err)
	}
	past := good
	past.Flagged, past.Until = "2026-11-10", "2026-11-24"
	if err := WriteSuspicious(&out, listHead, []Suspect{past}, private); err == nil || !strings.Contains(err.Error(), "before the list is made") {
		t.Errorf("a release past its last day: %v", err)
	}
	if err := WriteSuspicious(&out, Head{Made: listHead.Made}, nil, private); err == nil {
		t.Error("a list with no sequence number was written")
	}

	edge := good
	edge.Flagged, edge.Until = "2026-11-29", "2026-12-13"
	if err := WriteSuspicious(&out, listHead, []Suspect{edge}, private); err != nil {
		t.Errorf("fourteen days: %v", err)
	}
	if err := WriteSuspicious(&out, listHead, nil, private); err != nil {
		t.Errorf("an empty list: %v", err)
	}
}

func TestTheReaderRefusesWhatTheWriterWouldNot(t *testing.T) {
	public, private := testKey("list")
	trusted := []ed25519.PublicKey{public}
	head := "blackmere suspicious list\t1\nmade\t2026-11-29T09:00:00Z\nseq\t7\n"
	line := func(name, version, until string) string {
		return "npm\t" + name + "\t" + version + "\tR-1\t2026-11-28\t" + until + "\tWhy.\n"
	}
	for _, c := range []struct {
		name, body, want string
	}{
		{"out of order", head + "entries\t2\n\n" + line("b", "1.0.0", "2026-12-01") + line("a", "1.0.0", "2026-12-01"), "out of order"},
		{"twice", head + "entries\t2\n\n" + line("a", "1.0.0", "2026-12-01") + line("a", "1.0.0", "2026-12-01"), "out of order or there twice"},
		{"fewer than it says", head + "entries\t2\n\n" + line("a", "1.0.0", "2026-12-01"), "says it has 2 entries and has 1"},
		{"fifteen days", head + "entries\t1\n\n" + line("a", "1.0.0", "2026-12-13"), "more than 14 days"},
		{"six fields", head + "entries\t1\n\nnpm\ta\t1.0.0\tR-1\t2026-11-28\t2026-12-01\n", "fewer fields"},
		{"the copy's title", "blackmere index copy\t1\nmade\t2026-11-29T09:00:00Z\nseq\t7\nentries\t0\n\n", "does not begin as one"},
		{"a later form", "blackmere suspicious list\t2\n", "form \"2\""},
	} {
		_, err := OpenSuspicious(sealList(t, c.body, private), trusted)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error saying %q", c.name, err, c.want)
		}
	}

	l, err := OpenSuspicious(sealList(t, head+"entries\t1\n\nnpm\ta\t1.0.0\tR-1\t2026-11-28\t2026-12-01\tWhy.\tlater\n", private), trusted)
	if err != nil || l.Len() != 1 {
		t.Fatalf("a field after the seventh: %v", err)
	}
}

func FuzzOpenSuspicious(f *testing.F) {
	public, private := testKey("fuzz")
	var good bytes.Buffer
	if err := WriteSuspicious(&good, listHead, sampleSuspects(), private); err != nil {
		f.Fatal(err)
	}
	var c bytes.Buffer
	if err := Write(&c, testHead, sampleEntries(), private); err != nil {
		f.Fatal(err)
	}
	f.Add(good.Bytes())
	f.Add(c.Bytes())
	f.Add(good.Bytes()[:headerLen])
	f.Add([]byte{})

	trusted := []ed25519.PublicKey{public}
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := OpenSuspicious(data, trusted)
		if bytes.Equal(data, good.Bytes()) {
			if err != nil {
				t.Fatalf("the one good list was refused: %v", err)
			}
			return
		}
		if err == nil {
			t.Fatalf("a list nobody signed was read: %d releases", l.Len())
		}
		if !errors.Is(err, ErrSuspiciousSignature) {
			t.Fatalf("bytes nobody signed got past the signature: %v", err)
		}
	})
}

func FuzzParseSuspicious(f *testing.F) {
	head := "blackmere suspicious list\t1\nmade\t2026-11-29T09:00:00Z\nseq\t7\n"
	f.Add(head + "entries\t1\n\nnpm\ta\t1.0.0\tR-1\t2026-11-28\t2026-12-01\tWhy.\n")
	f.Add(head + "entries\t2\n\nnpm\ta\t1.0.0\tR-1\t2026-11-28\t2026-12-01\tWhy.\npypi\tb\t2rc1\tR-2\t2026-11-29\t2026-12-13\tWhy not.\tlater\n")
	f.Add(head + "entries\t0\n\n")
	f.Add("")

	_, private := testKey("fuzz")
	public := private.Public().(ed25519.PublicKey)
	f.Fuzz(func(t *testing.T, body string) {
		l, err := parseSuspicious([]byte(body))
		if err != nil {
			return
		}
		all := l.Suspects()
		suspects := make([]Suspect, len(all))
		for i, s := range all {
			suspects[i] = *s
		}

		h := l.Head
		for _, s := range suspects {
			if until, err := time.Parse(dayLayout, s.Until); err == nil && until.Before(h.Made) {
				h.Made = until
			}
		}
		var out bytes.Buffer
		if err := WriteSuspicious(&out, h, suspects, private); err != nil {
			t.Fatalf("the reader accepted what the writer refuses: %v", err)
		}
		again, err := OpenSuspicious(out.Bytes(), []ed25519.PublicKey{public})
		if err != nil || again.Len() != l.Len() {
			t.Fatalf("written and read back: %v", err)
		}
		for i, s := range again.Suspects() {
			if *s != suspects[i] {
				t.Fatalf("release %d read back as %+v, was %+v", i, *s, suspects[i])
			}
		}
	})
}
