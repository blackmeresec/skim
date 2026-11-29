package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"blackmere.dev/skim/release"
	"blackmere.dev/skim/update"
)

type releases struct {
	key      *ecdsa.PrivateKey
	latest   string
	files    map[string][]byte
	requests atomic.Int64
	server   *httptest.Server
}

func serveReleases(t *testing.T, latest string, program []byte) *releases {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	name, ok := release.ProgramFor(runtime.GOOS, runtime.GOARCH)
	if !ok {
		t.Skipf("the releases have no program for %s, %s", runtime.GOOS, runtime.GOARCH)
	}
	sum := sha256.Sum256(program)
	sums := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), name))
	digest := sha256.Sum256(sums)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	r := &releases{key: key, latest: latest, files: map[string][]byte{
		latest + "/" + name: program, latest + "/" + release.SumsFile: sums, latest + "/" + release.SigFile: signature,
	}}
	r.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.requests.Add(1)
		path := strings.TrimPrefix(req.URL.Path, "/")
		if path == update.LatestFile {
			fmt.Fprintln(w, r.latest)
			return
		}
		data, ok := r.files[path]
		if !ok {
			http.NotFound(w, req)
			return
		}
		if _, err := w.Write(data); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(r.server.Close)
	return r
}

func (r *releases) env(t *testing.T, version string, set map[string]string) (autoEnv, string) {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "blackmere")
	if err := os.WriteFile(exe, []byte("the program that runs today"), 0o755); err != nil {
		t.Fatal(err)
	}
	return autoEnv{
		getenv: func(name string) string { return set[name] },
		exe:    func() (string, error) { return exe, nil },
		source: func() (update.Source, error) {
			return update.Source{Base: r.server.URL, Agent: "blackmere/" + version, Keys: []*ecdsa.PublicKey{&r.key.PublicKey}}, nil
		},
		now:     time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC),
		dir:     t.TempDir(),
		version: version,
		goos:    runtime.GOOS,
		goarch:  runtime.GOARCH,
	}, exe
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAutoUpdateReplacesTheProgramAndSaysSo(t *testing.T) {
	r := serveReleases(t, "0.2.0", []byte("the program of 0.2.0"))
	env, exe := r.env(t, "0.1.0", nil)
	var stderr strings.Builder
	autoUpdate(skimOptions{}, &stderr, env)
	if got := read(t, exe); got != "the program of 0.2.0" {
		t.Errorf("the program is now %q", got)
	}
	if stderr.String() != "blackmere: updated from 0.1.0 to 0.2.0; the next run uses it.\n" {
		t.Errorf("it said %q", stderr.String())
	}
}

func TestAutoUpdateMakesNoRequestWhereItMustNotUpdate(t *testing.T) {
	cases := map[string]struct {
		version string
		set     map[string]string
		opts    skimOptions
		before  func(t *testing.T, env *autoEnv, exe string)
	}{
		"in CI":                        {version: "0.1.0", set: map[string]string{"CI": "true"}},
		"in GitHub Actions":            {version: "0.1.0", set: map[string]string{"GITHUB_ACTIONS": "true"}},
		"in Jenkins":                   {version: "0.1.0", set: map[string]string{"JENKINS_URL": "http://ci.example"}},
		"turned off":                   {version: "0.1.0", set: map[string]string{"BLACKMERE_NO_UPDATE": "1"}},
		"with --index":                 {version: "0.1.0", opts: skimOptions{indexFile: "copy"}},
		"in a commit hook":             {version: "0.1.0", opts: skimOptions{hook: true}},
		"for a program (--json)":       {version: "0.1.0", opts: skimOptions{json: true}},
		"a build of the source":        {version: "0.0.0-dev"},
		"a build for the e2e tests":    {version: "0.0.0-e2e"},
		"no folder for the last check": {version: "0.1.0", before: func(t *testing.T, env *autoEnv, exe string) { env.dir = "" }},
		"a folder for the last check that cannot be made": {version: "0.1.0", before: func(t *testing.T, env *autoEnv, exe string) {
			file := filepath.Join(t.TempDir(), "a file")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			env.dir = filepath.Join(file, "blackmere")
		}},
		"checked an hour ago": {version: "0.1.0", before: func(t *testing.T, env *autoEnv, exe string) {
			if err := markChecked(env.dir, env.now.Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := serveReleases(t, "0.2.0", []byte("the program of 0.2.0"))
			env, exe := r.env(t, c.version, c.set)
			if c.before != nil {
				c.before(t, &env, exe)
			}
			var stderr strings.Builder
			autoUpdate(c.opts, &stderr, env)
			if n := r.requests.Load(); n != 0 {
				t.Errorf("%d requests were made", n)
			}
			if got := read(t, exe); got != "the program that runs today" {
				t.Errorf("the program is now %q", got)
			}
			if stderr.Len() != 0 {
				t.Errorf("it said %q", stderr.String())
			}
		})
	}
}

func readOnly(t *testing.T, exe string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("as root every folder can be written to")
	}
	if err := os.Chmod(filepath.Dir(exe), 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(filepath.Dir(exe), 0o755); err != nil {
			t.Error(err)
		}
	})
}

func TestAutoUpdateWhereItCannotReplaceSaysHow(t *testing.T) {
	r := serveReleases(t, "0.2.0", []byte("the program of 0.2.0"))
	env, exe := r.env(t, "0.1.0", nil)
	readOnly(t, exe)
	var stderr strings.Builder
	autoUpdate(skimOptions{}, &stderr, env)
	autoUpdate(skimOptions{}, &stderr, env)
	want := "blackmere: blackmere 0.2.0 is out, and this user cannot replace " + exe + ": run \"sudo blackmere update\", or the installer again as the user who installed it.\n"
	if stderr.String() != want {
		t.Errorf("it said %q, want %q", stderr.String(), want)
	}
	if n := r.requests.Load(); n != 1 {
		t.Errorf("%d requests, want 1 (latest.txt, once)", n)
	}
	if got := read(t, exe); got != "the program that runs today" {
		t.Errorf("the program is now %q", got)
	}

	current, exe := r.env(t, "0.2.0", nil)
	readOnly(t, exe)
	stderr.Reset()
	autoUpdate(skimOptions{}, &stderr, current)
	if stderr.Len() != 0 {
		t.Errorf("an up-to-date program said %q", stderr.String())
	}
}

func TestAutoUpdateAsksAtMostOnceADay(t *testing.T) {
	r := serveReleases(t, "0.1.0", []byte("the same release"))
	env, _ := r.env(t, "0.1.0", nil)
	var stderr strings.Builder
	autoUpdate(skimOptions{}, &stderr, env)
	autoUpdate(skimOptions{}, &stderr, env)
	env.now = env.now.Add(23 * time.Hour)
	autoUpdate(skimOptions{}, &stderr, env)
	if n := r.requests.Load(); n != 1 {
		t.Errorf("%d requests in a day, want 1", n)
	}
	env.now = env.now.Add(2 * time.Hour)
	autoUpdate(skimOptions{}, &stderr, env)
	if n := r.requests.Load(); n != 2 {
		t.Errorf("%d requests after more than a day, want 2", n)
	}
	if stderr.Len() != 0 {
		t.Errorf("an up-to-date program said %q", stderr.String())
	}
}

func TestAutoUpdateWithNoServerSaysOneLine(t *testing.T) {
	r := serveReleases(t, "0.2.0", []byte("the program of 0.2.0"))
	env, exe := r.env(t, "0.1.0", nil)
	r.server.Close()
	var stderr strings.Builder
	autoUpdate(skimOptions{}, &stderr, env)
	autoUpdate(skimOptions{}, &stderr, env)
	if lines := strings.Count(stderr.String(), "\n"); lines != 1 || !strings.HasPrefix(stderr.String(), "blackmere: could not check for a newer version: ") {
		t.Errorf("it said %q", stderr.String())
	}
	if got := read(t, exe); got != "the program that runs today" {
		t.Errorf("the program is now %q", got)
	}
}

func TestAutoUpdateRefusesAReleaseThatDoesNotVerify(t *testing.T) {
	r := serveReleases(t, "0.2.0", []byte("the program of 0.2.0"))
	name, ok := release.ProgramFor(runtime.GOOS, runtime.GOARCH)
	if !ok {
		t.Skip("no program for this system")
	}
	r.files["0.2.0/"+name] = []byte("something else")
	env, exe := r.env(t, "0.1.0", nil)
	var stderr strings.Builder
	autoUpdate(skimOptions{}, &stderr, env)
	if !strings.HasPrefix(stderr.String(), "blackmere: could not update to 0.2.0: ") {
		t.Errorf("it said %q", stderr.String())
	}
	if got := read(t, exe); got != "the program that runs today" {
		t.Errorf("the program is now %q", got)
	}
}

func TestDueForCheck(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if !dueForCheck(dir, now) {
		t.Error("never checked, and not due")
	}
	if err := markChecked(dir, now); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		at   time.Time
		want bool
	}{{now, false}, {now.Add(23 * time.Hour), false}, {now.Add(24 * time.Hour), true}, {now.Add(-time.Hour), true}} {
		if got := dueForCheck(dir, c.at); got != c.want {
			t.Errorf("at %v: due %v", c.at, got)
		}
	}
	for _, garbage := range []string{"", "yesterday", strings.Repeat("9", 100)} {
		if err := os.WriteFile(filepath.Join(dir, checkedFile), []byte(garbage), 0o600); err != nil {
			t.Fatal(err)
		}
		if !dueForCheck(dir, now) {
			t.Errorf("a record of %q, and not due", garbage)
		}
	}
}

func TestUpdateCommand(t *testing.T) {
	saved := version
	t.Cleanup(func() { version = saved })

	var stdout, stderr strings.Builder
	version = "0.0.0-dev"
	if code := run([]string{"update"}, &stdout, &stderr); code != updateFailed || !strings.Contains(stderr.String(), "not a release") {
		t.Errorf("a build of the source: %d, %q", code, stderr.String())
	}

	r := serveReleases(t, "0.2.0", []byte("the program of 0.2.0"))
	der, err := x509PublicKey(&r.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	savedKey := testReleaseKey
	testReleaseKey = der
	t.Cleanup(func() { testReleaseKey = savedKey })
	t.Setenv("BLACKMERE_RELEASE_URL", r.server.URL)

	for _, c := range []struct {
		version, args, want string
	}{
		{"0.1.0", "--check", "blackmere 0.2.0 is out; this is 0.1.0. \"blackmere update\" updates it.\n"},
		{"0.2.0", "", "blackmere is up to date (0.2.0).\n"},
		{"0.3.0", "--check", "blackmere is up to date (0.3.0).\n"},
	} {
		version = c.version
		stdout.Reset()
		stderr.Reset()
		args := []string{"update"}
		if c.args != "" {
			args = append(args, c.args)
		}
		if code := run(args, &stdout, &stderr); code != updateDone || stdout.String() != c.want {
			t.Errorf("%s %v: %d, %q, %q", c.version, args, code, stdout.String(), stderr.String())
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"update", "--now"}, &stdout, &stderr); code != updateAsked || !strings.Contains(stderr.String(), `no option "--now"`) {
		t.Errorf("an option it does not have: %d, %q", code, stderr.String())
	}

	exe := filepath.Join(t.TempDir(), "blackmere")
	if err := os.WriteFile(exe, []byte("the program that runs today"), 0o755); err != nil {
		t.Fatal(err)
	}
	readOnly(t, exe)
	savedProgram := program
	program = func() (string, error) { return exe, nil }
	t.Cleanup(func() { program = savedProgram })
	version = "0.1.0"
	stdout.Reset()
	stderr.Reset()
	want := "blackmere update: blackmere 0.2.0 is out, and this user cannot replace " + exe + ": run \"sudo blackmere update\", or the installer again as the user who installed it.\n"
	if code := run([]string{"update"}, &stdout, &stderr); code != updateFailed || stderr.String() != want {
		t.Errorf("a program this user cannot replace: %d, %q", code, stderr.String())
	}
	if got := read(t, exe); got != "the program that runs today" {
		t.Errorf("the program is now %q", got)
	}
}

func x509PublicKey(key *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}
