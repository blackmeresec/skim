package indexsource

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"blackmere.dev/skim/indexcopy"
)

func listWith(t *testing.T, seq uint64, key ed25519.PrivateKey) []byte {
	t.Helper()
	var out bytes.Buffer
	head := indexcopy.Head{Made: time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC), Seq: seq}
	suspects := []indexcopy.Suspect{{Ecosystem: indexcopy.NPM, Name: "left-pad", Version: "1.3.1", Review: "R-1", Flagged: "2026-11-25", Until: "2026-12-09", Note: "Why."}}
	if err := indexcopy.WriteSuspicious(&out, head, suspects, key); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestTheListIsKeptBesideTheCopyAndApartFromIt(t *testing.T) {
	public, private := keyFor("a")
	lists, copies := newServer(t), newServer(t)
	dir := t.TempDir()
	tick := &clock{now: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	keys := []ed25519.PublicKey{public}
	list := Source{URL: lists.URL + "/index/v1/suspicious", Dir: dir, Keys: keys, Now: tick.Now}
	cp := Source{URL: copies.URL + "/index/v1/copy", Dir: dir, Keys: keys, Now: tick.Now}
	getList := func() GotList {
		t.Helper()
		got, err := list.GetList(context.Background())
		if err != nil {
			t.Fatalf("GetList: %v", err)
		}
		return got
	}

	lists.body, lists.tag = listWith(t, 5, private), `"five"`
	copies.body, copies.tag = copyWith(t, 10, private), `"ten"`
	if got := getList(); got.List.Seq != 5 || got.List.Len() != 1 || got.Problem != "" {
		t.Fatalf("the list: seq %d, %d releases, %q", got.List.Seq, got.List.Len(), got.Problem)
	}
	if got, err := cp.Get(context.Background()); err != nil || got.Copy.Seq != 10 {
		t.Fatalf("the copy beside it: %v", err)
	}
	if kept := fileAt(t, filepath.Join(dir, listFile.kept)); !bytes.Equal(kept, lists.body) {
		t.Error("the list was not kept as it was served")
	}
	if kept := fileAt(t, filepath.Join(dir, copyFile.kept)); !bytes.Equal(kept, copies.body) {
		t.Error("keeping the list touched the copy")
	}

	tick.now = tick.now.Add(30 * time.Minute)
	if got := getList(); got.List.Seq != 5 || len(lists.requests) != 1 || len(copies.requests) != 1 {
		t.Errorf("within the hour: seq %d, %d and %d requests", got.List.Seq, len(lists.requests), len(copies.requests))
	}

	tick.now = tick.now.Add(2 * time.Hour)
	lists.body, lists.tag = listWith(t, 4, private), `"four"`
	if got := getList(); got.List.Seq != 5 || got.Problem != "What the suspicious list's address served is older than the list kept here, and was refused." {
		t.Errorf("an older list: seq %d, %q", got.List.Seq, got.Problem)
	}

	lists.body, lists.tag = copyWith(t, 50, private), `"fifty"`
	if got := getList(); got.List.Seq != 5 || !strings.Contains(got.Problem, "refused: the suspicious list is not signed by a key this program trusts") {
		t.Errorf("the copy as the list: seq %d, %q", got.List.Seq, got.Problem)
	}
	if kept := fileAt(t, filepath.Join(dir, listFile.kept)); !bytes.Equal(kept, listWith(t, 5, private)) {
		t.Error("a refused list replaced the kept one")
	}
}

func TestNoListIsSaidAsNone(t *testing.T) {
	public, _ := keyFor("a")
	srv := newServer(t)
	srv.status = http.StatusInternalServerError
	source := Source{URL: srv.URL + "/index/v1/suspicious", Dir: t.TempDir(), Keys: []ed25519.PublicKey{public}}
	got, err := source.GetList(context.Background())
	if !errors.Is(err, ErrNoList) || got.List != nil {
		t.Fatalf("%v, want ErrNoList", err)
	}
	if want := "there is no suspicious list to check against: The suspicious list could not be reached (the server answered 500)"; err.Error() != want {
		t.Errorf("%q, want %q", err.Error(), want)
	}

	path := filepath.Join(t.TempDir(), "list")
	if _, err := ListFromFile(path, []ed25519.PublicKey{public}); err == nil {
		t.Error("a list from a file that is not there")
	}
}

func TestALimitIsSaidInWords(t *testing.T) {
	public, private := keyFor("a")
	srv := newServer(t)
	tick := &clock{now: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	source := Source{URL: srv.URL + "/index/v1/copy", Dir: dir, Keys: []ed25519.PublicKey{public}, Now: tick.Now}
	limit := "this address has asked for the Index's files 100 times in an hour, the most one address may; it may ask again in 23 minutes"

	srv.status = http.StatusTooManyRequests
	srv.header = http.Header{"Ratelimit-Policy": {`"index";q=100;w=3600`}, "Retry-After": {"1380"}}
	if _, err := source.Get(context.Background()); !errors.Is(err, ErrNoCopy) || !strings.Contains(err.Error(), "("+limit+")") {
		t.Fatalf("nothing kept: %v", err)
	}

	srv.status, srv.body = http.StatusOK, copyWith(t, 10, private)
	if _, err := source.Get(context.Background()); err != nil {
		t.Fatal(err)
	}
	tick.now = tick.now.Add(2 * time.Hour)
	srv.status = http.StatusTooManyRequests
	got, err := source.Get(context.Background())
	if err != nil || got.Copy.Seq != 10 || got.Problem != "The Index could not be reached ("+limit+")." {
		t.Errorf("a copy kept: %v, %q", err, got.Problem)
	}

	for _, c := range []struct {
		header http.Header
		want   string
	}{
		{http.Header{"Ratelimit-Policy": {`"index";q=100;w=7200`}, "Retry-After": {tick.now.Add(2*time.Hour + 90*time.Minute).UTC().Format(http.TimeFormat)}}, "100 times in 2 hours, the most one address may; it may ask again in 90 minutes)"},
		{http.Header{"Ratelimit-Policy": {"no numbers here"}, "Retry-After": {"30"}}, "more often than the Index allows; it may ask again in a minute)"},
		{http.Header{}, "(this address has asked for the Index's files more often than the Index allows)"},
	} {
		srv.header = c.header
		tick.now = tick.now.Add(2 * time.Hour)
		if got, err := source.Get(context.Background()); err != nil || !strings.Contains(got.Problem, c.want) {
			t.Errorf("%v: %v, %q, want %q in it", c.header, err, got.Problem, c.want)
		}
	}
}

func TestSpansAreSaidAsAPersonSaysThem(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want string
	}{
		{0, "a minute"},
		{59 * time.Second, "a minute"},
		{61 * time.Second, "2 minutes"},
		{23 * time.Minute, "23 minutes"},
		{time.Hour, "an hour"},
		{90 * time.Minute, "90 minutes"},
		{2 * time.Hour, "2 hours"},
	} {
		if got := span(c.d); got != c.want {
			t.Errorf("%v: %q, want %q", c.d, got, c.want)
		}
	}
}
