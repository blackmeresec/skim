package update

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"blackmere.dev/skim/release"
)

const goos, goarch = "linux", "amd64"

var program = "blackmere-" + goos + "-" + goarch

type served struct {
	t        *testing.T
	key      *ecdsa.PrivateKey
	latest   string
	files    map[string][]byte
	requests atomic.Int64
	server   *httptest.Server
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func serve(t *testing.T, key *ecdsa.PrivateKey, version string, bytes []byte) *served {
	t.Helper()
	s := &served{t: t, key: key, latest: version, files: map[string][]byte{}}
	sum := sha256.Sum256(bytes)
	sums := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), program))
	s.files[version+"/"+program] = bytes
	s.sign(version, sums)
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests.Add(1)
		path := strings.TrimPrefix(r.URL.Path, "/releases/")
		if path == LatestFile {
			fmt.Fprintln(w, s.latest)
			return
		}
		data, ok := s.files[path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if _, err := w.Write(data); err != nil {
			t.Errorf("serving %s: %v", path, err)
		}
	}))
	t.Cleanup(s.server.Close)
	return s
}

func (s *served) sign(version string, sums []byte) {
	digest := sha256.Sum256(sums)
	signature, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		s.t.Fatal(err)
	}
	s.files[version+"/"+release.SumsFile] = sums
	s.files[version+"/"+release.SigFile] = signature
}

func (s *served) source(keys ...*ecdsa.PublicKey) Source {
	if keys == nil {
		keys = []*ecdsa.PublicKey{&s.key.PublicKey}
	}
	return Source{Base: s.server.URL + "/releases", Agent: "blackmere/test", Keys: keys}
}

func installed(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "blackmere")
	if err := os.WriteFile(exe, []byte("the program that runs today"), 0o755); err != nil {
		t.Fatal(err)
	}
	return exe
}

func contents(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func nothingLeft(t *testing.T, exe string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(exe))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("the folder holds %v; an update must leave only the program", names)
	}
}

func TestANewerReleaseReplacesTheProgram(t *testing.T) {
	s := serve(t, newKey(t), "0.2.0", []byte("the program of 0.2.0"))
	source := s.source()
	latest, err := source.Latest(context.Background())
	if err != nil || latest != "0.2.0" {
		t.Fatalf("latest: %q, %v", latest, err)
	}
	exe := installed(t)
	if err := source.Apply(context.Background(), "0.1.0", latest, goos, goarch, exe); err != nil {
		t.Fatal(err)
	}
	if got := contents(t, exe); got != "the program of 0.2.0" {
		t.Errorf("the program is now %q", got)
	}
	info, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Errorf("the new program's mode is %v", info.Mode().Perm())
	}
	nothingLeft(t, exe)
}

func TestAReleaseThatDoesNotHoldReplacesNothing(t *testing.T) {
	cases := map[string]func(s *served) Source{
		"signed with another key": func(s *served) Source {
			return s.source(&newKey(t).PublicKey)
		},
		"the program changed after it was listed": func(s *served) Source {
			s.files["0.2.0/"+program] = []byte("the program of 0.2.0, with one byte more")
			return s.source()
		},
		"SHA256SUMS changed after it was signed": func(s *served) Source {
			s.files["0.2.0/"+release.SumsFile] = []byte(strings.Repeat("0", 64) + "  " + program + "\n")
			return s.source()
		},
		"no signature": func(s *served) Source {
			delete(s.files, "0.2.0/"+release.SigFile)
			return s.source()
		},
		"no program for this system in it": func(s *served) Source {
			sum := sha256.Sum256([]byte("x"))
			s.sign("0.2.0", []byte(hex.EncodeToString(sum[:])+"  blackmere-plan9-amd64\n"))
			return s.source()
		},
		"a signature larger than any": func(s *served) Source {
			s.files["0.2.0/"+release.SigFile] = make([]byte, maxSig+1)
			return s.source()
		},
		"the program missing": func(s *served) Source {
			delete(s.files, "0.2.0/"+program)
			return s.source()
		},
		"no key at all": func(s *served) Source {
			return Source{Base: s.server.URL + "/releases"}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s := serve(t, newKey(t), "0.2.0", []byte("the program of 0.2.0"))
			source := change(s)
			exe := installed(t)
			if err := source.Apply(context.Background(), "0.1.0", "0.2.0", goos, goarch, exe); err == nil {
				t.Fatal("it was applied")
			}
			if got := contents(t, exe); got != "the program that runs today" {
				t.Errorf("the program is now %q", got)
			}
			nothingLeft(t, exe)
		})
	}
}

func TestAProgramLargerThanTheLimitIsNotKept(t *testing.T) {
	saved := maxProgram
	maxProgram = 16
	t.Cleanup(func() { maxProgram = saved })
	s := serve(t, newKey(t), "0.2.0", []byte("seventeen bytes!!"))
	exe := installed(t)
	err := s.source().Apply(context.Background(), "0.1.0", "0.2.0", goos, goarch, exe)
	if err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("applied, or for another reason: %v", err)
	}
	if got := contents(t, exe); got != "the program that runs today" {
		t.Errorf("the program is now %q", got)
	}
	nothingLeft(t, exe)
}

func TestADownloadCutShortReplacesNothing(t *testing.T) {
	s := serve(t, newKey(t), "0.2.0", []byte("the program of 0.2.0"))
	cut := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/releases/")
		data := s.files[path]
		if path == "0.2.0/"+program {
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			if _, err := w.Write(data[:5]); err != nil {
				t.Error(err)
			}
			return
		}
		if _, err := w.Write(data); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(cut.Close)
	source := s.source()
	source.Base = cut.URL + "/releases"
	exe := installed(t)
	if err := source.Apply(context.Background(), "0.1.0", "0.2.0", goos, goarch, exe); err == nil {
		t.Fatal("a download cut short was applied")
	}
	if got := contents(t, exe); got != "the program that runs today" {
		t.Errorf("the program is now %q", got)
	}
	nothingLeft(t, exe)
}

func TestOnlyANewerReleaseIsApplied(t *testing.T) {
	s := serve(t, newKey(t), "0.2.0", []byte("the program of 0.2.0"))
	for _, current := range []string{"0.2.0", "0.3.0", "1.0.0", "0.0.0-dev", "not a version"} {
		exe := installed(t)
		before := s.requests.Load()
		if err := s.source().Apply(context.Background(), current, "0.2.0", goos, goarch, exe); err == nil {
			t.Errorf("0.2.0 was applied over %s", current)
		}
		if s.requests.Load() != before {
			t.Errorf("over %s, a request was made to find out", current)
		}
	}
}

func TestNewer(t *testing.T) {
	cases := []struct {
		current, latest string
		want            bool
	}{
		{"0.1.0", "0.2.0", true},
		{"0.1.0", "0.1.1", true},
		{"0.9.0", "0.10.0", true},
		{"1.0.0-rc1", "1.0.0", true},
		{"0.2.0", "0.2.0", false},
		{"0.2.0", "0.1.0", false},
		{"0.0.0-dev", "0.2.0", false},
		{"0.0.0-e2e", "0.2.0", false},
		{"0.1.0", "0.0.0-dev", false},
		{"0.1", "0.2", false},
		{"0.1.0", "", false},
		{"0.1.0", "0.2.0\n", false},
	}
	for _, c := range cases {
		if got := Newer(c.current, c.latest); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.current, c.latest, got)
		}
	}
}

func TestParseLatest(t *testing.T) {
	for body, want := range map[string]string{"0.2.0\n": "0.2.0", "0.2.0": "0.2.0", " 1.10.3 \r\n": "1.10.3", "2.0.0-rc1\n": "2.0.0-rc1"} {
		if got, err := ParseLatest([]byte(body)); err != nil || got != want {
			t.Errorf("%q read as %q, %v", body, got, err)
		}
	}
	for _, body := range []string{"", "\n", "latest", "0.2.0 0.3.0", "0.0.0-dev", "../0.2.0", "0.2.0/x", strings.Repeat("1.", 40) + "0", "<html>"} {
		if got, err := ParseLatest([]byte(body)); err == nil {
			t.Errorf("%q read as %q", body, got)
		}
	}
}

func TestOnlyHTTPSOrThisMachine(t *testing.T) {
	for _, base := range []string{"http://skim.blackmere.dev/releases", "ftp://skim.blackmere.dev", "skim.blackmere.dev/releases", "https://user:pw@skim.blackmere.dev", "https://skim.blackmere.dev/releases?x=1", ""} {
		if _, err := joined(base, LatestFile); err == nil {
			t.Errorf("%q was taken as an address for releases", base)
		}
	}
	for _, base := range []string{"https://skim.blackmere.dev/releases", "https://skim.blackmere.dev/releases/", "http://127.0.0.1:8080/releases", "http://localhost/releases"} {
		if _, err := joined(base, LatestFile); err != nil {
			t.Errorf("%q was refused: %v", base, err)
		}
	}
}

func FuzzParseLatest(f *testing.F) {
	for _, seed := range []string{"0.2.0\n", "", "../x", "0.0.0-dev", "1.2.3-rc1"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		got, err := ParseLatest(body)
		if err != nil {
			return
		}
		if !IsRelease(got) {
			t.Fatalf("%q read as %q, which is no release's version", body, got)
		}
		if strings.Contains(got, "..") || strings.ContainsAny(got, "/\\") {
			t.Fatalf("%q read as %q, which could reach another path", body, got)
		}
	})
}

func TestAnErrorFromTheServerIsSaid(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nothing here", http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	_, err := Source{Base: down.URL}.Latest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("a server that answered 503 gave %v", err)
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	if _, err := (Source{Base: closed.URL}).Latest(context.Background()); err == nil || errors.Is(err, context.Canceled) {
		t.Errorf("a server that is not there gave %v", err)
	}
}
