package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"blackmere.dev/skim/indexcopy"
	"blackmere.dev/skim/indexkeys"
)

func trustTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed := sha256.Sum256([]byte("cmd test key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	before := testIndexKey
	testIndexKey = base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
	t.Cleanup(func() { testIndexKey = before })
	return private
}

func copyMade(t *testing.T, made time.Time, key ed25519.PrivateKey) []byte {
	t.Helper()
	entries := []indexcopy.Entry{
		{Ecosystem: indexcopy.NPM, Name: "node-ipc", Ranges: []indexcopy.Range{{From: "10.1.1", To: "10.1.3"}}, Records: []string{"GHSA-97m3-w2cp-4xx6"}, Since: "2022-03-16"},
		{Ecosystem: indexcopy.PyPI, Name: "mistralai", Versions: []indexcopy.Flagged{{Version: "2.4.6"}}, Records: []string{"GHSA-wx9m-wx4f-4cmg", "MAL-2026-3608"}},
	}
	var file bytes.Buffer
	if err := indexcopy.Write(&file, indexcopy.Head{Made: made, Seq: uint64(made.Unix())}, entries, key); err != nil {
		t.Fatal(err)
	}
	return file.Bytes()
}

func lockWith(nodeIPC string) string {
	return `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "dependencies": {"express": "4.19.2", "node-ipc": "` + nodeIPC + `"}},
    "node_modules/express": {"version": "4.19.2", "resolved": "https://registry.npmjs.org/express/-/express-4.19.2.tgz"},
    "node_modules/node-ipc": {"version": "` + nodeIPC + `", "resolved": "https://registry.npmjs.org/node-ipc/-/node-ipc-` + nodeIPC + `.tgz"}
  }
}
`
}

func in(t *testing.T, files map[string]string) (indexFile string) {
	t.Helper()
	key := trustTestKey(t)
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(root)

	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("BLACKMERE_INDEX_URL", "")
	t.Setenv("BLACKMERE_SUSPICIOUS_URL", "http://127.0.0.1:1/suspicious")
	indexFile = filepath.Join(t.TempDir(), "index-copy")
	if err := os.WriteFile(indexFile, copyMade(t, time.Now().Add(-time.Hour), key), 0o600); err != nil {
		t.Fatal(err)
	}
	return indexFile
}

func skimWith(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(append([]string{"skim"}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestSkimPrintsWhatTheDocumentationShows(t *testing.T) {
	index := in(t, map[string]string{"package-lock.json": lockWith("10.1.1")})
	code, stdout, stderr := skimWith("--index", index)
	want := "" +
		"package-lock.json         2 packages\n" +
		"Checking                  2/2\n" +
		"\n" +
		"✗ node-ipc@10.1.1         compromised\n" +
		"  move to                 10.1.3\n" +
		"\n" +
		"1 compromised. Exit code 1.\n"
	if code != exitFinding || stdout != want || stderr != "" {
		t.Errorf("exit %d\nstdout:\n%s\nstderr:\n%s\nwant exit 1 and:\n%s", code, stdout, stderr, want)
	}

	if err := os.WriteFile("package-lock.json", []byte(lockWith("10.1.3")), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = skimWith("--index", index)
	want = "" +
		"package-lock.json         2 packages\n" +
		"Checking                  2/2\n" +
		"\n" +
		"✓ every package           clear\n" +
		"\n" +
		"0 compromised. Exit code 0.\n"
	if code != exitClear || stdout != want || stderr != "" {
		t.Errorf("exit %d\nstdout:\n%s\nstderr:\n%s\nwant exit 0 and:\n%s", code, stdout, stderr, want)
	}
}

func TestSkimJSON(t *testing.T) {
	index := in(t, map[string]string{"package-lock.json": lockWith("10.1.1")})
	code, stdout, _ := skimWith("--json", "--index", index)
	var got struct {
		Compromised []struct {
			Name, Version string
			MoveTo        string `json:"move_to"`
		}
		ExitCode int `json:"exit_code"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, stdout)
	}
	if code != exitFinding || got.ExitCode != exitFinding || len(got.Compromised) != 1 || got.Compromised[0].Name != "node-ipc" || got.Compromised[0].Version != "10.1.1" || got.Compromised[0].MoveTo != "10.1.3" {
		t.Errorf("exit %d, read back as %+v", code, got)
	}
}

func TestSkimWithNoCopyIsNeverClear(t *testing.T) {
	index := in(t, map[string]string{"package-lock.json": lockWith("10.1.3")})
	good, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(good)
	changed[len(changed)-1] ^= 1
	_, otherKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"a copy someone changed": changed,
		"a copy by another key":  copyMade(t, time.Now(), otherKey),
		"a file that is no copy": []byte("lockfileVersion: '9.0'\n"),
		"an empty file":          nil,
	}
	for name, content := range cases {
		path := filepath.Join(t.TempDir(), "copy")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := skimWith("--index", path)
		if code != exitNotChecked || !strings.Contains(stdout, "0 compromised. 1 not checked. Exit code 2.") || strings.Contains(stdout, "clear") {
			t.Errorf("%s: exit %d\n%s", name, code, stdout)
		}

		code, stdout, _ = skimWith("--json", "--index", path)
		if code != exitNotChecked || strings.Contains(stdout, "compromised") || !strings.Contains(stdout, `"exit_code": 2`) {
			t.Errorf("%s, as JSON: exit %d\n%s", name, code, stdout)
		}
	}
	if code, _, _ := skimWith("--index", filepath.Join(t.TempDir(), "absent")); code != exitNotChecked {
		t.Errorf("a copy that is not there: exit %d", code)
	}
}

func TestSkimFetchesTheCopyAndKeepsIt(t *testing.T) {
	in(t, map[string]string{"package-lock.json": lockWith("10.1.1")})
	served := copyMade(t, time.Now().Add(-time.Minute), trustTestKey(t))
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if agent := r.Header.Get("User-Agent"); agent != "blackmere/"+version {
			t.Errorf("the request says it is from %q", agent)
		}
		if _, err := w.Write(served); err != nil {
			t.Errorf("the test server could not answer: %v", err)
		}
	}))
	defer server.Close()
	list := listMade(t, time.Now().Add(-time.Minute), trustTestKey(t))
	lists := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := w.Write(list); err != nil {
			t.Errorf("the test server could not answer: %v", err)
		}
	}))
	defer lists.Close()
	t.Setenv("BLACKMERE_SUSPICIOUS_URL", lists.URL+"/index/v1/suspicious")

	t.Setenv("BLACKMERE_INDEX_URL", "http://127.0.0.1:1/copy")
	if code, stdout, _ := skimWith(); code != exitNotChecked || !strings.Contains(stdout, "There is no copy of the Index to check against") {
		t.Errorf("nobody to ask: exit %d\n%s", code, stdout)
	}

	if code, stdout, stderr := skimWith("--index-url", server.URL+"/index/v1/copy"); code != exitFinding || requests != 1 || stderr != "" {
		t.Errorf("fetched: exit %d after %d requests\n%s\n%s", code, requests, stdout, stderr)
	}

	if code, _, _ := skimWith(); code != exitFinding || requests != 1 {
		t.Errorf("from the kept copy: exit %d after %d requests", code, requests)
	}

	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	if code, stdout, _ := skimWith("--index-url", "http://example.com/copy"); code != exitNotChecked || !strings.Contains(stdout, "must be https") {
		t.Errorf("an http address: exit %d\n%s", code, stdout)
	}
}

func TestSkimSaysWhenTheCopyIsOld(t *testing.T) {
	in(t, map[string]string{"package-lock.json": lockWith("10.1.3")})
	key := trustTestKey(t)
	old := filepath.Join(t.TempDir(), "old")
	made := time.Now().Add(-5 * 24 * time.Hour)
	if err := os.WriteFile(old, copyMade(t, made, key), 0o600); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := skimWith("--index", old)
	if code != exitClear || !strings.Contains(stderr, "was made on "+made.UTC().Format("2006-01-02")) || !strings.Contains(stdout, "Exit code 0.") {
		t.Errorf("an old copy: exit %d\n%s\n%s", code, stdout, stderr)
	}

	for _, args := range [][]string{{"--index", old, "--max-age", "3d"}, {"--index", old, "--max-age=72h"}} {
		if code, stdout, _ := skimWith(args...); code != exitNotChecked || !strings.Contains(stdout, "older than --max-age allows") {
			t.Errorf("%v: exit %d\n%s", args, code, stdout)
		}
	}

	if code, _, _ := skimWith("--index", old, "--max-age", "6d"); code != exitClear {
		t.Errorf("--max-age 6d: exit %d", code)
	}
}

func TestSkimSetsAsideWhatTheProjectSetAside(t *testing.T) {
	until := time.Now().UTC().Add(30 * 24 * time.Hour).Format("2006-01-02")
	aside := "node-ipc@10.1.1\nnote     \"not in the built app\"\nuntil    " + until + "\n"
	index := in(t, map[string]string{"package-lock.json": lockWith("10.1.1"), "skim-set-aside.txt": aside})

	code, stdout, _ := skimWith("--index", index)
	want := "" +
		"package-lock.json         2 packages\n" +
		"Checking                  2/2\n" +
		"\n" +
		"- node-ipc@10.1.1         set aside until " + until + "\n" +
		"  note                    not in the built app\n" +
		"\n" +
		"✓ every other package     clear\n" +
		"\n" +
		"0 compromised. 1 set aside. Exit code 0.\n"
	if code != exitClear || stdout != want {
		t.Errorf("set aside: exit %d\n%s\nwant:\n%s", code, stdout, want)
	}

	if code, _, _ := skimWith("--index", index, "--no-set-aside"); code != exitFinding {
		t.Errorf("--no-set-aside: exit %d", code)
	}

	empty := filepath.Join(t.TempDir(), "none.txt")
	if err := os.WriteFile(empty, []byte("# nothing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := skimWith("--index", index, "--set-aside", empty); code != exitFinding {
		t.Errorf("--set-aside with an empty file: exit %d", code)
	}
	if code, stdout, _ := skimWith("--index", index, "--set-aside", filepath.Join(t.TempDir(), "absent.txt")); code != exitFinding || !strings.Contains(stdout, "sets nothing aside") {
		t.Errorf("--set-aside with a file that is not there: exit %d\n%s", code, stdout)
	}

	if err := os.WriteFile("skim-set-aside.txt", []byte("node-ipc@10.1.1\nnote for good\nuntil 9999-12-31\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ = skimWith("--index", index)
	if code != exitFinding || !strings.Contains(stdout, "? skim-set-aside.txt sets nothing aside") || !strings.Contains(stdout, "more than a year away") {
		t.Errorf("a faulty file: exit %d\n%s", code, stdout)
	}

	if err := os.WriteFile("package-lock.json", []byte(lockWith("10.1.3")), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := skimWith("--index", index); code != exitNotChecked {
		t.Errorf("a faulty file and a clean lockfile: exit %d", code)
	}

	if err := os.Remove("skim-set-aside.txt"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(empty, "skim-set-aside.txt"); err != nil {
		t.Fatal(err)
	}
	if code, stdout, _ := skimWith("--index", index); code != exitNotChecked || !strings.Contains(stdout, "it is a link") {
		t.Errorf("a set-aside file that is a link: exit %d\n%s", code, stdout)
	}
}

func TestSkimArguments(t *testing.T) {
	index := in(t, map[string]string{"a/package-lock.json": lockWith("10.1.1"), "b/package-lock.json": lockWith("10.1.3")})

	for _, tc := range []struct {
		args []string
		exit int
	}{
		{[]string{"--index", index}, exitFinding},
		{[]string{"--index", index, "b"}, exitClear},
		{[]string{"b", "--index", index}, exitClear},
		{[]string{"--index=" + index, "b/package-lock.json"}, exitClear},
		{[]string{"--index", index, "a", "b"}, exitFinding},
		{[]string{"--index", index, "--", "b"}, exitClear},
		{[]string{"--index", index, "absent"}, exitNotChecked},
		{[]string{"--index", index, "b", "absent"}, exitNotChecked},
	} {
		if code, stdout, _ := skimWith(tc.args...); code != tc.exit {
			t.Errorf("%v: exit %d, want %d\n%s", tc.args, code, tc.exit, stdout)
		}
	}

	for _, args := range [][]string{
		{"--jsno"}, {"-json"}, {"--index"}, {"--index="}, {"--max-age", "soon"}, {"--max-age", "0d"}, {"--max-age", "-3d"},
		{"--json=yes"}, {"--json", "--hook"}, {"--set-aside", "x", "--no-set-aside"}, {"--index", index, "--index-url", "https://example.com"},
		{"--\x1b[2J"},
	} {
		code, stdout, stderr := skimWith(args...)
		if code != exitNotChecked || stdout != "" || !strings.Contains(stderr, "Usage: blackmere skim") {
			t.Errorf("%q: exit %d, stdout %q", args, code, stdout)
		}
		if strings.Contains(stderr, "\x1b") {
			t.Errorf("%q: the escape was printed back", args)
		}
	}
	if code, stdout, _ := skimWith("--help"); code != exitClear || !strings.Contains(stdout, "Usage: blackmere skim") {
		t.Errorf("--help: exit %d", code)
	}
}

func TestSkimAsAHook(t *testing.T) {
	index := in(t, map[string]string{"package-lock.json": lockWith("10.1.1")})
	code, stdout, _ := skimWith("--hook", "--index", index)
	if want := "✗ node-ipc@10.1.1 is compromised\nNothing was committed.\n"; code != exitFinding || stdout != want {
		t.Errorf("exit %d, %q; want %q", code, stdout, want)
	}
	if err := os.WriteFile("package-lock.json", []byte(lockWith("10.1.3")), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := skimWith("--hook", "--index", index); code != exitClear || stdout != "" || stderr != "" {
		t.Errorf("a clean commit: exit %d, %q, %q", code, stdout, stderr)
	}
	if code, stdout, _ := skimWith("--hook", "--index", filepath.Join(t.TempDir(), "absent")); code != exitNotChecked || !strings.HasSuffix(stdout, "Nothing was committed.\n") {
		t.Errorf("no copy: exit %d, %q", code, stdout)
	}
}

func TestInstallHook(t *testing.T) {
	in(t, map[string]string{"package-lock.json": lockWith("10.1.3")})
	hook := filepath.Join(".git", "hooks", "pre-commit")

	if code, _, stderr := skimWith("--install-hook"); code != exitNotChecked || !strings.Contains(stderr, "not the top of a git repository") {
		t.Errorf("no repository: exit %d, %q", code, stderr)
	}
	if err := os.Mkdir(".git", 0o755); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := skimWith("--install-hook"); code != exitClear || !strings.Contains(stdout, "The hook is in .git/hooks/pre-commit") {
		t.Errorf("installing: exit %d, %q, %q", code, stdout, stderr)
	}
	info, err := os.Stat(hook)
	if err != nil || info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("the hook is not there, or cannot be run: %v", err)
	}
	written, err := os.ReadFile(hook)
	if err != nil || !strings.HasPrefix(string(written), "#!/bin/sh\n") || !strings.HasSuffix(string(written), "exec blackmere skim --hook\n") {
		t.Errorf("the hook is %q (%v)", written, err)
	}

	if code, stdout, _ := skimWith("--install-hook"); code != exitClear || !strings.Contains(stdout, "already") {
		t.Errorf("installing twice: exit %d, %q", code, stdout)
	}

	theirs := "#!/bin/sh\nnpm test\n"
	if err := os.WriteFile(hook, []byte(theirs), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := skimWith("--install-hook")
	if after, err := os.ReadFile(hook); err != nil || string(after) != theirs || code != exitNotChecked || !strings.Contains(stderr, "does not change it") {
		t.Errorf("an existing hook: exit %d, %q, now %q (%v)", code, stderr, after, err)
	}

	elsewhere := t.TempDir()
	if err := os.RemoveAll(filepath.Join(".git", "hooks")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(".git", "hooks")); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := skimWith("--install-hook"); code != exitNotChecked {
		t.Errorf("hooks is a link: exit %d", code)
	}
	if entries, err := os.ReadDir(elsewhere); err != nil || len(entries) != 0 {
		t.Errorf("something was written through the link: %v (%v)", entries, err)
	}
}

type closed struct{}

func (closed) Write([]byte) (int, error) { return 0, errors.New("the pipe is closed") }

func TestAResultNobodyGotIsNotClear(t *testing.T) {
	index := in(t, map[string]string{"package-lock.json": lockWith("10.1.3")})
	var stderr bytes.Buffer
	if code := run([]string{"skim", "--index", index}, closed{}, &stderr); code != exitNotChecked {
		t.Errorf("a clean run nobody could read: exit %d, want %d", code, exitNotChecked)
	}

	if err := os.WriteFile("package-lock.json", []byte(lockWith("10.1.1")), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"skim", "--index", index}, closed{}, &stderr); code != exitFinding {
		t.Errorf("a finding nobody could read: exit %d, want %d", code, exitFinding)
	}
	if code := run([]string{"version"}, closed{}, &stderr); code != exitNotChecked {
		t.Errorf("a version nobody could read: exit %d", code)
	}
}

func TestTheRealKeyIsAKey(t *testing.T) {
	keys, err := trustedKeys()
	if err != nil {
		t.Fatalf("the keys built in: %v", err)
	}
	index, err := indexkeys.Trusted()
	if err != nil || len(keys) != len(index) || len(keys) == 0 {
		t.Fatalf("the keys built in: %d, the Index's: %d (%v)", len(keys), len(index), err)
	}

	if testIndexKey != "" {
		t.Error("a test key is set outside a test that sets it")
	}
}
