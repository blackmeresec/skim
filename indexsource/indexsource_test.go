package indexsource

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"blackmere.dev/skim/indexcopy"
)

func keyFor(word string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte("indexsource test key: " + word))
	private := ed25519.NewKeyFromSeed(seed[:])
	return private.Public().(ed25519.PublicKey), private
}

func copyWith(t *testing.T, seq uint64, key ed25519.PrivateKey) []byte {
	t.Helper()
	var out bytes.Buffer
	head := indexcopy.Head{Made: time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC), Seq: seq}
	entries := []indexcopy.Entry{{Ecosystem: indexcopy.NPM, Name: "node-ipc", Ranges: []indexcopy.Range{{From: "10.1.1", To: "10.1.3"}}, Records: []string{"GHSA-97m3-w2cp-4xx6"}}}
	if err := indexcopy.Write(&out, head, entries, key); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

type server struct {
	*httptest.Server
	body   []byte
	tag    string
	status int

	header   http.Header
	requests []*http.Request
}

func newServer(t *testing.T) *server {
	s := &server{status: http.StatusOK}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests = append(s.requests, r)
		if s.status != http.StatusOK {
			for name, values := range s.header {
				w.Header()[name] = values
			}
			w.WriteHeader(s.status)
			return
		}
		if s.tag != "" && r.Header.Get("If-None-Match") == s.tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if s.tag != "" {
			w.Header().Set("ETag", s.tag)
		}
		if _, err := w.Write(s.body); err != nil {
			t.Errorf("the test server could not answer: %v", err)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func fileAt(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return data
}

func TestTheWholeLifeOfAKeptCopy(t *testing.T) {
	public, private := keyFor("a")
	srv := newServer(t)
	dir := t.TempDir()
	tick := &clock{now: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
	source := Source{URL: srv.URL + "/index/v1/copy", Dir: filepath.Join(dir, "kept"), Keys: []ed25519.PublicKey{public}, Agent: "blackmere/test", Now: tick.Now}
	get := func() Got {
		t.Helper()
		got, err := source.Get(context.Background())
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		return got
	}

	srv.body, srv.tag = copyWith(t, 10, private), `"ten"`
	if got := get(); got.Copy.Seq != 10 || got.Problem != "" {
		t.Fatalf("first fetch: seq %d, problem %q", got.Copy.Seq, got.Problem)
	}
	if len(srv.requests) != 1 {
		t.Fatalf("%d requests, want 1", len(srv.requests))
	}
	if kept, err := os.ReadFile(filepath.Join(source.Dir, copyFile.kept)); err != nil || !bytes.Equal(kept, srv.body) {
		t.Fatalf("the copy was not kept as it was served: %v", err)
	}
	if info, err := os.Stat(source.Dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the folder it is kept in is open to others: %v", info.Mode())
	}

	first := srv.requests[0]
	if first.Header.Get("User-Agent") != "blackmere/test" {
		t.Errorf("User-Agent %q", first.Header.Get("User-Agent"))
	}
	var names []string
	for name := range first.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	if got := strings.Join(names, ","); got != "Accept-Encoding,User-Agent" {
		t.Errorf("the first request carried %s", got)
	}
	if first.URL.RawQuery != "" || first.Method != http.MethodGet {
		t.Errorf("the request was %s %s", first.Method, first.URL)
	}

	tick.now = tick.now.Add(time.Minute)
	if got := get(); got.Copy.Seq != 10 || len(srv.requests) != 1 {
		t.Fatalf("a minute later: seq %d after %d requests", got.Copy.Seq, len(srv.requests))
	}

	tick.now = tick.now.Add(2 * time.Hour)
	if got := get(); got.Copy.Seq != 10 || got.Problem != "" || len(srv.requests) != 2 {
		t.Fatalf("unchanged: seq %d, problem %q, %d requests", got.Copy.Seq, got.Problem, len(srv.requests))
	}
	if tag := srv.requests[1].Header.Get("If-None-Match"); tag != `"ten"` {
		t.Errorf("the second request did not say what is kept: %q", tag)
	}

	tick.now = tick.now.Add(time.Minute)
	if get(); len(srv.requests) != 2 {
		t.Fatalf("asked again a minute after being told nothing changed")
	}

	tick.now = tick.now.Add(2 * time.Hour)
	srv.body, srv.tag = copyWith(t, 20, private), `"twenty"`
	if got := get(); got.Copy.Seq != 20 || got.Problem != "" {
		t.Fatalf("a newer copy: seq %d, problem %q", got.Copy.Seq, got.Problem)
	}

	tick.now = tick.now.Add(2 * time.Hour)
	srv.body, srv.tag = copyWith(t, 10, private), `"ten"`
	got := get()
	if got.Copy.Seq != 20 || !strings.Contains(got.Problem, "older than the copy kept here") {
		t.Fatalf("an older copy: seq %d, problem %q", got.Copy.Seq, got.Problem)
	}

	changed := copyWith(t, 30, private)
	changed[len(changed)-1] ^= 1
	srv.body, srv.tag = changed, `"thirty"`
	got = get()
	if got.Copy.Seq != 20 || !strings.Contains(got.Problem, "refused") {
		t.Fatalf("a changed copy: seq %d, problem %q", got.Copy.Seq, got.Problem)
	}

	_, other := keyFor("someone else")
	srv.body = copyWith(t, 40, other)
	if got = get(); got.Copy.Seq != 20 || !strings.Contains(got.Problem, "refused") {
		t.Fatalf("a copy by another key: seq %d, problem %q", got.Copy.Seq, got.Problem)
	}

	if kept := fileAt(t, filepath.Join(source.Dir, copyFile.kept)); !bytes.Equal(kept, copyWith(t, 20, private)) {
		t.Fatal("a refused copy replaced the kept one")
	}

	srv.status = http.StatusInternalServerError
	if got = get(); got.Copy.Seq != 20 || !strings.Contains(got.Problem, "answered 500") {
		t.Fatalf("a failing server: seq %d, problem %q", got.Copy.Seq, got.Problem)
	}
	srv.Close()
	if got = get(); got.Copy.Seq != 20 || !strings.Contains(got.Problem, "could not be reached") {
		t.Fatalf("no server: seq %d, problem %q", got.Copy.Seq, got.Problem)
	}
}

func TestWithNothingKeptAFailureIsNoCopy(t *testing.T) {
	public, private := keyFor("a")
	_, other := keyFor("someone else")
	changed := copyWith(t, 10, private)
	changed[40] ^= 1

	cases := map[string]func(*server){
		"the server fails":             func(s *server) { s.status = http.StatusBadGateway },
		"not found":                    func(s *server) { s.status = http.StatusNotFound },
		"a changed copy":               func(s *server) { s.body = changed },
		"a copy by another key":        func(s *server) { s.body = copyWith(t, 10, other) },
		"not a copy at all":            func(s *server) { s.body = []byte("<html>hello</html>") },
		"nothing":                      func(s *server) { s.body = nil },
		"larger than any copy":         func(s *server) { s.body = make([]byte, indexcopy.MaxFile+1) },
		"unchanged, with nothing kept": func(s *server) { s.status = http.StatusNotModified },
		"the server is gone":           func(s *server) { s.Close() },
	}
	for name, arrange := range cases {
		srv := newServer(t)
		arrange(srv)
		dir := filepath.Join(t.TempDir(), "kept")
		got, err := Source{URL: srv.URL, Dir: dir, Keys: []ed25519.PublicKey{public}}.Get(context.Background())
		if !errors.Is(err, ErrNoCopy) || got.Copy != nil {
			t.Errorf("%s: %v, want ErrNoCopy and no copy", name, err)
		}
		if _, statErr := os.Stat(filepath.Join(dir, copyFile.kept)); statErr == nil {
			t.Errorf("%s: something was kept", name)
		}
	}
}

func TestAnAddressItWillNotAsk(t *testing.T) {
	public, _ := keyFor("a")
	for _, address := range []string{"", "not an address", "http://example.com/copy", "ftp://127.0.0.1/copy", "https://user:secret@example.com/copy", "file:///etc/passwd"} {
		_, err := Source{URL: address, Keys: []ed25519.PublicKey{public}}.Get(context.Background())
		if !errors.Is(err, ErrNoCopy) {
			t.Errorf("%q: %v, want ErrNoCopy", address, err)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("%q: the password is in the error: %v", address, err)
		}
	}
}

func TestNothingIsKeptWhenThereIsNowhereToKeepIt(t *testing.T) {
	public, private := keyFor("a")
	srv := newServer(t)
	srv.body, srv.tag = copyWith(t, 10, private), `"ten"`
	source := Source{URL: srv.URL, Keys: []ed25519.PublicKey{public}}
	for range 2 {
		got, err := source.Get(context.Background())
		if err != nil || got.Copy.Seq != 10 {
			t.Fatalf("Get: %v", err)
		}
	}

	if len(srv.requests) != 2 || srv.requests[1].Header.Get("If-None-Match") != "" {
		t.Errorf("%d requests, second with tag %q", len(srv.requests), srv.requests[1].Header.Get("If-None-Match"))
	}

	blocked := filepath.Join(t.TempDir(), "a file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	source.Dir = filepath.Join(blocked, "under a file")
	got, err := source.Get(context.Background())
	if err != nil || got.Copy.Seq != 10 {
		t.Fatalf("nowhere to keep it: %v", err)
	}
	if !strings.Contains(got.Problem, "could not be kept on this machine") {
		t.Errorf("nowhere to keep it, and nothing said: %q", got.Problem)
	}
}

func TestAKeptFileThatDoesNotCheckOutIsNotUsed(t *testing.T) {
	public, private := keyFor("a")
	_, other := keyFor("someone else")
	for name, planted := range map[string][]byte{"rubbish": []byte("rubbish"), "by another key": copyWith(t, 99, other), "empty": nil} {
		srv := newServer(t)
		srv.body = copyWith(t, 10, private)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, copyFile.kept), planted, 0o600); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(dir, copyFile.checked), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := Source{URL: srv.URL, Dir: dir, Keys: []ed25519.PublicKey{public}}.Get(context.Background())
		if err != nil || got.Copy.Seq != 10 {
			t.Errorf("%s planted: %v", name, err)
		}
		if kept := fileAt(t, filepath.Join(dir, copyFile.kept)); !bytes.Equal(kept, srv.body) {
			t.Errorf("%s planted: it was not replaced by the good copy", name)
		}

		srv.Close()
		if err := os.WriteFile(filepath.Join(dir, copyFile.kept), planted, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, copyFile.checked)); err != nil {
			t.Fatal(err)
		}
		if _, err := (Source{URL: srv.URL, Dir: dir, Keys: []ed25519.PublicKey{public}}).Get(context.Background()); !errors.Is(err, ErrNoCopy) {
			t.Errorf("%s planted, no server: %v, want ErrNoCopy", name, err)
		}
	}
}

func TestFromFile(t *testing.T) {
	public, private := keyFor("a")
	keys := []ed25519.PublicKey{public}
	dir := t.TempDir()
	good := filepath.Join(dir, "copy")
	if err := os.WriteFile(good, copyWith(t, 10, private), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := FromFile(good, keys); err != nil || c.Seq != 10 {
		t.Fatalf("a good file: %v", err)
	}

	changed := copyWith(t, 10, private)
	changed[len(changed)/2] ^= 1
	bad := filepath.Join(dir, "changed")
	if err := os.WriteFile(bad, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FromFile(bad, keys); !errors.Is(err, indexcopy.ErrSignature) {
		t.Errorf("a changed file: %v, want ErrSignature", err)
	}
	if _, err := FromFile(filepath.Join(dir, "absent"), keys); err == nil || strings.Contains(err.Error(), dir) {
		t.Errorf("a file that is not there: %v (and the error should name the file, not its whole path)", err)
	}
	if _, err := FromFile(dir, keys); err == nil {
		t.Error("a folder was read as a copy")
	}
}
