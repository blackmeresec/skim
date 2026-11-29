package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"blackmere.dev/skim/indexcopy"
)

var (
	program string
	testKey ed25519.PrivateKey
)

func TestMain(m *testing.M) {
	code, err := setUp(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2e:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func setUp(m *testing.M) (code int, err error) {
	seed := sha256.Sum256([]byte("blackmere e2e key"))
	testKey = ed25519.NewKeyFromSeed(seed[:])
	public := base64.StdEncoding.EncodeToString(testKey.Public().(ed25519.PublicKey))

	dir, err := os.MkdirTemp("", "blackmere-e2e-")
	if err != nil {
		return 0, err
	}
	defer func() {
		if removeErr := os.RemoveAll(dir); err == nil {
			err = removeErr
		}
	}()
	program = filepath.Join(dir, "blackmere")
	build := exec.Command("go", "build", "-o", program, "-ldflags", "-X main.version=0.0.0-e2e -X main.testIndexKey="+public, "./cmd/blackmere")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		return 0, fmt.Errorf("building the program: %w\n%s", err, out)
	}
	return m.Run(), nil
}

func theCopy(t *testing.T, seq uint64, key ed25519.PrivateKey) []byte {
	t.Helper()
	entries := []indexcopy.Entry{
		{Ecosystem: indexcopy.NPM, Name: "node-ipc", Ranges: []indexcopy.Range{{From: "10.1.1", To: "10.1.3"}}, Records: []string{"GHSA-97m3-w2cp-4xx6"}, Since: "2022-03-16"},
		{Ecosystem: indexcopy.PyPI, Name: "mistralai", Versions: []indexcopy.Flagged{{Version: "2.4.6"}}, Records: []string{"GHSA-wx9m-wx4f-4cmg", "MAL-2026-3608"}, Since: "2026-05-12"},
		{Ecosystem: indexcopy.PyPI, Name: "ctx", Ranges: []indexcopy.Range{{To: "0.1.4", Through: true}, {From: "0.1.2.post1"}}, Records: []string{"GHSA-4g82-3jcr-q52w", "GHSA-67r3-h899-9w95"}, Since: "2022-05-25"},
		{Ecosystem: indexcopy.PyPI, Name: "pymocks", All: true, Records: []string{"MAL-2022-7426"}},
	}
	var file bytes.Buffer
	if err := indexcopy.Write(&file, indexcopy.Head{Made: time.Now().Add(-time.Hour), Seq: seq}, entries, key); err != nil {
		t.Fatal(err)
	}
	return file.Bytes()
}

func project(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, from := range files {
		var content []byte
		if text, literal := strings.CutPrefix(from, "="); literal {
			content = []byte(text)
		} else {
			var err error
			if content, err = os.ReadFile(filepath.Join("..", filepath.FromSlash(from))); err != nil {
				t.Fatal(err)
			}
		}
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

type run struct {
	code           int
	stdout, stderr string
}

func skim(t *testing.T, dir, home string, env []string, args ...string) run {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, program, append([]string{"skim"}, args...)...)
	command.Dir = dir
	command.Env = append([]string{"HOME=" + home, "XDG_CACHE_HOME=" + filepath.Join(home, "cache"), "BLACKMERE_INDEX_URL=http://127.0.0.1:1/nobody", "BLACKMERE_SUSPICIOUS_URL=http://127.0.0.1:1/nobody"}, env...)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err := command.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
	default:
		t.Fatalf("the program could not be run: %v", err)
	}
	got := run{code: command.ProcessState.ExitCode(), stdout: stdout.String(), stderr: stderr.String()}

	for _, crash := range []string{"panic:", "goroutine ", "runtime error"} {
		if strings.Contains(got.stderr, crash) || strings.Contains(got.stdout, crash) {
			t.Fatalf("the program crashed:\n%s\n%s", got.stdout, got.stderr)
		}
	}
	if got.code < 0 || got.code > 2 {
		t.Fatalf("exit %d: the program ends with 0, 1 or 2\n%s\n%s", got.code, got.stdout, got.stderr)
	}
	return got
}

func copyFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "index-copy")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestItIsTheProgramBuiltForTests(t *testing.T) {
	out, err := exec.Command(program, "version").Output()
	if err != nil || !strings.Contains(string(out), "blackmere 0.0.0-e2e") || !strings.Contains(string(out), "Built for tests") {
		t.Fatalf("version: %q, %v", out, err)
	}
}

func TestAFindingInEveryFormat(t *testing.T) {
	index := copyFile(t, theCopy(t, 10, testKey))
	cases := []struct {
		file, sample string
		finding      string
	}{
		{"package-lock.json", "lockfile/npmlock/testdata/v3-node-ipc.json", "✗ node-ipc@10.1.1         compromised\n  move to                 10.1.3\n"},
		{"pnpm-lock.yaml", "lockfile/pnpmlock/testdata/v9-node-ipc.yaml", "✗ node-ipc@10.1.1         compromised\n  move to                 10.1.3\n"},
		{"yarn.lock", "lockfile/yarnlock/testdata/classic-node-ipc.lock", "✗ node-ipc@10.1.1         compromised\n  move to                 10.1.3\n"},
		{"yarn.lock", "lockfile/yarnlock/testdata/berry-node-ipc.lock", "✗ node-ipc@10.1.1         compromised\n  move to                 10.1.3\n"},
		{"requirements.txt", "lockfile/requirements/testdata/hand-compromised.txt", "✗ mistralai==2.4.6        compromised\n  move to                 the record names no version\n"},
	}
	for _, tc := range cases {
		got := skim(t, project(t, map[string]string{tc.file: tc.sample}), t.TempDir(), nil, "--index", index)
		if got.code != 1 || !strings.Contains(got.stdout, tc.finding) || !strings.HasPrefix(got.stdout, tc.file+" ") {
			t.Errorf("%s: exit %d\n%s\n%s", tc.sample, got.code, got.stdout, got.stderr)
		}
		if !strings.Contains(got.stdout, " compromised. Exit code 1.\n") {
			t.Errorf("%s: the last line does not say what it ended with:\n%s", tc.sample, got.stdout)
		}
	}

	got := skim(t, project(t, map[string]string{"requirements.txt": "lockfile/requirements/testdata/hand-compromised.txt"}), t.TempDir(), nil, "--index", index)
	if !strings.Contains(got.stdout, "✗ ctx==0.2.2") || !strings.HasSuffix(got.stdout, "\n2 compromised. Exit code 1.\n") {
		t.Errorf("the requirements sample:\n%s", got.stdout)
	}
}

func TestACleanProjectInEveryFormat(t *testing.T) {
	index := copyFile(t, theCopy(t, 10, testKey))
	for file, sample := range map[string]string{
		"package-lock.json":   "lockfile/npmlock/testdata/v3-express.json",
		"npm-shrinkwrap.json": "lockfile/npmlock/testdata/v1-express.json",
		"pnpm-lock.yaml":      "lockfile/pnpmlock/testdata/v9-express.yaml",
		"yarn.lock":           "lockfile/yarnlock/testdata/classic-express.lock",
		"requirements.txt":    "lockfile/requirements/testdata/pip-freeze.txt",
	} {
		got := skim(t, project(t, map[string]string{file: sample}), t.TempDir(), nil, "--index", index)
		if got.code != 0 || !strings.Contains(got.stdout, "✓ every package           clear\n") || !strings.HasSuffix(got.stdout, "\n0 compromised. Exit code 0.\n") || got.stderr != "" {
			t.Errorf("%s: exit %d\n%s\n%s", sample, got.code, got.stdout, got.stderr)
		}
	}
}

func TestAWholeTreeAndItsJSON(t *testing.T) {
	index := copyFile(t, theCopy(t, 10, testKey))
	root := project(t, map[string]string{
		"apps/web/pnpm-lock.yaml":              "lockfile/pnpmlock/testdata/v9-express.yaml",
		"apps/api/pnpm-lock.yaml":              "lockfile/pnpmlock/testdata/v9-node-ipc.yaml",
		"packages/ui/yarn.lock":                "lockfile/yarnlock/testdata/berry-express.lock",
		"services/ml/requirements.txt":         "lockfile/requirements/testdata/pip-freeze.txt",
		"node_modules/dep/package-lock.json":   "lockfile/npmlock/testdata/v3-node-ipc.json",
		"services/ml/.venv/x/requirements.txt": "lockfile/requirements/testdata/hand-compromised.txt",
	})
	got := skim(t, root, t.TempDir(), nil, "--index", index)
	for _, line := range []string{
		"apps/api/pnpm-lock.yaml         ✗ 1 compromised\n",
		"apps/web/pnpm-lock.yaml         ✓ clear\n",
		"packages/ui/yarn.lock           ✓ clear\n",
		"services/ml/requirements.txt    ✓ clear\n",
		"\napps/api/pnpm-lock.yaml\n✗ node-ipc@10.1.1         compromised\n  move to                 10.1.3\n",
		"\n1 compromised. Exit code 1.\n",
	} {
		if !strings.Contains(got.stdout, line) {
			t.Errorf("the tree's report lacks %q:\n%s", line, got.stdout)
		}
	}
	if got.code != 1 || strings.Contains(got.stdout, "node_modules") || strings.Contains(got.stdout, ".venv") {
		t.Errorf("exit %d, or what is installed was read as the project's:\n%s", got.code, got.stdout)
	}

	asJSON := skim(t, root, t.TempDir(), nil, "--json", "--index", index)
	var report struct {
		Compromised []struct {
			Name, Version, Lockfile, Ecosystem string
			MoveTo                             string `json:"move_to"`
			Records                            []string
		}
		Lockfiles []struct {
			Path     string
			Packages int
			Checked  int
		}
		ExitCode int `json:"exit_code"`
	}
	if err := json.Unmarshal([]byte(asJSON.stdout), &report); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, asJSON.stdout)
	}
	if asJSON.code != 1 || report.ExitCode != 1 || len(report.Lockfiles) != 4 || len(report.Compromised) != 1 {
		t.Fatalf("exit %d, read back as %+v", asJSON.code, report)
	}
	if c := report.Compromised[0]; c.Name != "node-ipc" || c.Version != "10.1.1" || c.MoveTo != "10.1.3" || c.Lockfile != "apps/api/pnpm-lock.yaml" || c.Ecosystem != "npm" || len(c.Records) != 1 {
		t.Errorf("the finding: %+v", c)
	}
	for _, l := range report.Lockfiles {
		if l.Packages == 0 || l.Checked != l.Packages {
			t.Errorf("%s: %d of %d checked", l.Path, l.Checked, l.Packages)
		}
	}
}

type server struct {
	*httptest.Server
	mu       sync.Mutex
	body     []byte
	requests []*http.Request
}

func newServer(t *testing.T, body []byte) *server {
	s := &server{body: body}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, r)
		body := s.body
		s.mu.Unlock()
		if _, err := w.Write(body); err != nil {
			t.Errorf("the test server could not answer: %v", err)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *server) serve(body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.body = body
}

func (s *server) asked() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*http.Request(nil), s.requests...)
}

func TestTheCopyIsFetchedCheckedAndKept(t *testing.T) {
	dir := project(t, map[string]string{"pnpm-lock.yaml": "lockfile/pnpmlock/testdata/v9-node-ipc.yaml"})
	home := t.TempDir()
	srv := newServer(t, theCopy(t, 20, testKey))
	lists := newServer(t, theList(t, 5, testKey))
	url := []string{"BLACKMERE_INDEX_URL=" + srv.URL + "/index/v1/copy", "BLACKMERE_SUSPICIOUS_URL=" + lists.URL + "/index/v1/suspicious"}

	got := skim(t, dir, home, nil)
	if got.code != 2 || !strings.Contains(got.stdout, "There is no copy of the Index to check against") || !strings.HasSuffix(got.stdout, "\n0 compromised. 1 not checked. Exit code 2.\n") {
		t.Fatalf("nobody to ask: exit %d\n%s", got.code, got.stdout)
	}
	if asJSON := skim(t, dir, home, nil, "--json"); asJSON.code != 2 || strings.Contains(asJSON.stdout, "compromised") {
		t.Errorf("nobody to ask, as JSON: exit %d\n%s", asJSON.code, asJSON.stdout)
	}

	got = skim(t, dir, home, url)
	if got.code != 1 || !strings.Contains(got.stdout, "✗ node-ipc@10.1.1") || got.stderr != "" {
		t.Fatalf("fetched: exit %d\n%s\n%s", got.code, got.stdout, got.stderr)
	}
	asked := srv.asked()
	if len(asked) != 1 {
		t.Fatalf("%d requests, want 1", len(asked))
	}
	request := asked[0]
	if request.Method != http.MethodGet || request.URL.Path != "/index/v1/copy" || request.URL.RawQuery != "" || request.ContentLength > 0 {
		t.Errorf("the request was %s %s with %d bytes", request.Method, request.URL, request.ContentLength)
	}
	for name, values := range request.Header {
		switch name {
		case "User-Agent":
			if values[0] != "blackmere/0.0.0-e2e" {
				t.Errorf("User-Agent %q", values[0])
			}
		case "Accept-Encoding":
		default:
			t.Errorf("the request carried %s: %q", name, values)
		}
	}
	for _, said := range []string{"node-ipc", "pnpm-lock", filepath.Base(dir)} {
		if strings.Contains(request.URL.String()+fmt.Sprint(request.Header), said) {
			t.Errorf("the request says something about the project: %q", said)
		}
	}

	if got = skim(t, dir, home, nil); got.code != 1 {
		t.Errorf("from the kept copy: exit %d\n%s", got.code, got.stdout)
	}
	if len(srv.asked()) != 1 {
		t.Errorf("%d requests after a run from the kept copy", len(srv.asked()))
	}

	kept := filepath.Join(home, "cache", "blackmere")
	longAgo := time.Now().Add(-3 * time.Hour)
	if err := os.Chtimes(filepath.Join(kept, "index-copy.checked"), longAgo, longAgo); err != nil {
		t.Fatal(err)
	}
	srv.serve(theCopy(t, 5, testKey))
	got = skim(t, dir, home, url)
	if got.code != 1 || !strings.Contains(got.stderr, "older than the copy kept here") {
		t.Errorf("an older copy served: exit %d\n%s\n%s", got.code, got.stdout, got.stderr)
	}
	changed := theCopy(t, 30, testKey)
	changed[len(changed)-1] ^= 1
	srv.serve(changed)
	got = skim(t, dir, home, url)
	if got.code != 1 || !strings.Contains(got.stderr, "was refused") {
		t.Errorf("a changed copy served: exit %d\n%s\n%s", got.code, got.stdout, got.stderr)
	}

	got = skim(t, dir, t.TempDir(), url)
	if got.code != 2 || strings.Contains(got.stdout, "clear") {
		t.Errorf("a changed copy and nothing kept: exit %d\n%s", got.code, got.stdout)
	}

	_, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.serve(theCopy(t, 99, other))
	if got = skim(t, dir, t.TempDir(), url); got.code != 2 {
		t.Errorf("a copy by another key and nothing kept: exit %d\n%s", got.code, got.stdout)
	}
}

func TestHostileProjects(t *testing.T) {
	index := copyFile(t, theCopy(t, 10, testKey))
	secret := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secret, []byte("hunter2==1.0\npymocks==0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	broken := map[string]string{
		"package-lock.json": "={",
		"pnpm-lock.yaml":    "=lockfileVersion: '9.0'\npackages:\n\t- !!python/object:os.system\n",
		"yarn.lock":         "=# yarn lockfile v1\n\"unterminated@^1:\n  version \"1\n",
	}
	for file, content := range broken {
		got := skim(t, project(t, map[string]string{file: content}), t.TempDir(), nil, "--index", index)
		if got.code != 2 || !strings.Contains(got.stdout, "not checked") || strings.Contains(got.stdout, "clear") {
			t.Errorf("a broken %s: exit %d\n%s", file, got.code, got.stdout)
		}
	}
	for name, content := range map[string]string{
		"a megabyte of brackets": "=" + strings.Repeat("[", 1<<20),
		"a megabyte of braces":   "=" + strings.Repeat(`{"a":`, 200_000),
		"nothing but nulls":      "=" + strings.Repeat("\x00", 4096),
		"binary":                 "=\x7fELF\x02\x01\x01\x00\xff\xfe\xfd",
	} {
		for _, file := range []string{"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "requirements.txt"} {
			got := skim(t, project(t, map[string]string{file: content}), t.TempDir(), nil, "--index", index)
			if got.code == 1 || (got.code == 0 && file != "requirements.txt") {
				t.Errorf("%s as %s: exit %d\n%s", name, file, got.code, got.stdout)
			}
		}
	}

	linked := project(t, map[string]string{"README.md": "=hello"})
	if err := os.Symlink(secret, filepath.Join(linked, "requirements.txt")); err != nil {
		t.Fatal(err)
	}
	got := skim(t, linked, t.TempDir(), nil, "--index", index)
	if got.code != 2 || !strings.Contains(got.stdout, "requirements.txt is a link") || strings.Contains(got.stdout+got.stderr, "hunter2") || strings.Contains(got.stdout, "pymocks") {
		t.Errorf("a lockfile that is a link: exit %d\n%s\n%s", got.code, got.stdout, got.stderr)
	}

	painted := project(t, map[string]string{"a\x1b[2J\x1b[31mb/package-lock.json": "lockfile/npmlock/testdata/v3-node-ipc.json"})
	got = skim(t, painted, t.TempDir(), nil, "--index", index)
	if got.code != 1 || strings.Contains(got.stdout+got.stderr, "\x1b") || !strings.Contains(got.stdout, "a?[2J?[31mb/package-lock.json") {
		t.Errorf("a folder with an escape in its name: exit %d\n%q", got.code, got.stdout)
	}

	disguised := `{"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz"}}}`
	got = skim(t, project(t, map[string]string{"package-lock.json": "=" + disguised}), t.TempDir(), nil, "--index", index)
	if got.code != 1 || !strings.Contains(got.stdout, "✗ node-ipc@10.1.1") {
		t.Errorf("lodash by name, node-ipc by address: exit %d\n%s", got.code, got.stdout)
	}
}

func TestDeep(t *testing.T) {
	index := copyFile(t, theCopy(t, 10, testKey))
	dir := project(t, map[string]string{
		"node_modules/node-ipc/package.json": `={"name":"node-ipc","version":"10.1.1"}`,
		"Dockerfile":                         "=FROM python:3.13\nRUN pip install mistralai==2.4.6\n",
	})
	home := t.TempDir()
	entry, err := json.Marshal(map[string]any{
		"key":  "make-fetch-happen:request-cache:https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz",
		"time": time.Date(2022, 3, 16, 10, 0, 0, 0, time.UTC).UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	bucket := filepath.Join(home, ".npm", "_cacache", "index-v5", "aa", "bb")
	if err := os.MkdirAll(bucket, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bucket, "cc"), append(append([]byte("0000\t"), entry...), '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	got := skim(t, dir, home, nil, "--deep", "--index", index)
	for _, want := range []string{
		"In this project",
		"On this machine",
		"~/.npm (npm's cache)",
		"  installed at            node_modules/node-ipc",
		"  named at                Dockerfile:2",
		"  downloaded              2022-03-16, into npm's cache",
	} {
		if !strings.Contains(got.stdout, want) {
			t.Errorf("no %q in\n%s", want, got.stdout)
		}
	}
	if got.code != 1 {
		t.Errorf("exit %d, want 1\n%s\n%s", got.code, got.stdout, got.stderr)
	}

	asJSON := skim(t, dir, home, nil, "--deep", "--json", "--index", index)
	var report struct {
		Compromised []struct{ Name, Kind, Where string } `json:"compromised"`
	}
	if err := json.Unmarshal([]byte(asJSON.stdout), &report); err != nil {
		t.Fatalf("%v\n%s", err, asJSON.stdout)
	}
	kinds := map[string]bool{}
	for _, f := range report.Compromised {
		kinds[f.Kind+" "+f.Name+" "+f.Where] = true
	}
	for _, want := range []string{"installed node-ipc node_modules/node-ipc", "source mistralai Dockerfile:2", "cache node-ipc downloaded 2022-03-16"} {
		if !kinds[want] {
			t.Errorf("no %q in the JSON: %v", want, kinds)
		}
	}

	if plain := skim(t, dir, home, nil, "--index", index); plain.code != 2 {
		t.Errorf("without --deep: exit %d\n%s", plain.code, plain.stdout)
	}

	if hook := skim(t, dir, home, nil, "--deep", "--hook", "--index", index); hook.code != 2 || !strings.Contains(hook.stderr, "--deep reads the whole machine") {
		t.Errorf("--deep --hook: exit %d\n%s", hook.code, hook.stderr)
	}
}

func TestSetAsideAndTheHook(t *testing.T) {
	index := copyFile(t, theCopy(t, 10, testKey))
	until := time.Now().UTC().Add(60 * 24 * time.Hour).Format("2006-01-02")
	dir := project(t, map[string]string{
		"pnpm-lock.yaml":     "lockfile/pnpmlock/testdata/v9-node-ipc.yaml",
		"skim-set-aside.txt": "=node-ipc@10.1.1\nnote     \"not in the built app\"\nuntil    " + until + "\n",
	})
	got := skim(t, dir, t.TempDir(), nil, "--index", index)
	if got.code != 0 || !strings.Contains(got.stdout, "- node-ipc@10.1.1         set aside until "+until+"\n  note                    not in the built app\n") || !strings.HasSuffix(got.stdout, "\n0 compromised. 1 set aside. Exit code 0.\n") {
		t.Errorf("set aside: exit %d\n%s", got.code, got.stdout)
	}
	if got = skim(t, dir, t.TempDir(), nil, "--index", index, "--no-set-aside"); got.code != 1 {
		t.Errorf("--no-set-aside: exit %d\n%s", got.code, got.stdout)
	}

	got = skim(t, dir, t.TempDir(), nil, "--index", index, "--no-set-aside", "--hook")
	if got.code != 1 || got.stdout != "✗ node-ipc@10.1.1 is compromised\nNothing was committed.\n" {
		t.Errorf("the hook: exit %d\n%q", got.code, got.stdout)
	}

	if err := os.Mkdir(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got = skim(t, dir, t.TempDir(), nil, "--install-hook"); got.code != 0 {
		t.Fatalf("installing the hook: exit %d\n%s\n%s", got.code, got.stdout, got.stderr)
	}
	hook, err := os.ReadFile(filepath.Join(dir, ".git", "hooks", "pre-commit"))
	if err != nil || !strings.HasSuffix(string(hook), "exec blackmere skim --hook\n") {
		t.Errorf("the hook written: %q, %v", hook, err)
	}
}

func TestTheRealCopy(t *testing.T) {
	index := os.Getenv("BLACKMERE_E2E_REAL_COPY")
	if index == "" {
		t.Skip("no real copy named in BLACKMERE_E2E_REAL_COPY")
	}

	lock := func(packages ...string) string {
		var entries []string
		placed := map[string]int{}
		for _, p := range packages {
			name, version, _ := strings.Cut(p, " ")
			folder := "node_modules/" + name
			if placed[name]++; placed[name] > 1 {
				folder = fmt.Sprintf("node_modules/holder-%d/node_modules/%s", placed[name], name)
			}
			entries = append(entries, fmt.Sprintf("%q: {\"version\": %q, \"resolved\": \"https://registry.npmjs.org/%s/-/%s-%s.tgz\"}", folder, version, name, name, version))
		}
		return `={"lockfileVersion": 3, "packages": {"": {"name": "app"}, ` + strings.Join(entries, ", ") + `}}`
	}
	cases := []struct {
		name  string
		files map[string]string
		exit  int
		says  []string
		not   []string
	}{
		{"node-ipc, as the documentation shows it", map[string]string{"pnpm-lock.yaml": "lockfile/pnpmlock/testdata/v9-node-ipc.yaml"}, 1,
			[]string{"✗ node-ipc@10.1.1         compromised\n  move to                 10.1.3\n", "\n1 compromised. Exit code 1.\n"}, nil},
		{"the others the site shows", map[string]string{"package-lock.json": lock("event-stream 3.3.6", "ua-parser-js 0.7.29", "colors 1.4.1", "express 4.19.2")}, 1,
			[]string{"✗ event-stream@3.3.6      compromised\n  move to                 4.0.0\n", "✗ ua-parser-js@0.7.29     compromised\n  move to                 0.7.30\n", "✗ colors@1.4.1            compromised\n  move to                 the record names no version\n", "\n3 compromised. Exit code 1.\n"}, []string{"express"}},
		{"the versions beside them are not flagged, nor by an ordinary advisory", map[string]string{"package-lock.json": lock("event-stream 4.0.1", "ua-parser-js 0.7.22", "ua-parser-js 1.0.33", "colors 1.4.0", "node-ipc 10.1.3", "lodash 4.17.21", "express 4.19.2")}, 0,
			[]string{"✓ every package           clear\n", "\n0 compromised. Exit code 0.\n"}, []string{"✗"}},
		{"PyPI", map[string]string{"requirements.txt": "lockfile/requirements/testdata/hand-compromised.txt"}, 1,
			[]string{"✗ mistralai==2.4.6", "✗ ctx==0.2.2", "\n2 compromised. Exit code 1.\n"}, nil},
		{"real projects, as their package managers wrote them", map[string]string{
			"a/package-lock.json": "lockfile/npmlock/testdata/v3-express.json", "b/pnpm-lock.yaml": "lockfile/pnpmlock/testdata/v9-express.yaml",
			"c/yarn.lock": "lockfile/yarnlock/testdata/classic-express.lock", "d/yarn.lock": "lockfile/yarnlock/testdata/berry-express.lock",
			"e/requirements.txt": "lockfile/requirements/testdata/pip-freeze.txt", "f/requirements.txt": "lockfile/requirements/testdata/pip-compile-hashes.txt",
		}, 0, []string{"\n0 compromised. Exit code 0.\n"}, []string{"✗", "?"}},
	}
	for _, tc := range cases {
		got := skim(t, project(t, tc.files), t.TempDir(), nil, "--index", index)
		if got.code != tc.exit {
			t.Errorf("%s: exit %d, want %d\n%s\n%s", tc.name, got.code, tc.exit, got.stdout, got.stderr)
		}
		for _, says := range tc.says {
			if !strings.Contains(got.stdout, says) {
				t.Errorf("%s: it does not say %q:\n%s", tc.name, says, got.stdout)
			}
		}
		for _, not := range tc.not {
			if strings.Contains(got.stdout, not) {
				t.Errorf("%s: it says %q:\n%s", tc.name, not, got.stdout)
			}
		}
	}
}
