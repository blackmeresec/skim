package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"blackmere.dev/skim/indexcopy"
)

func listMade(t *testing.T, made time.Time, key ed25519.PrivateKey) []byte {
	t.Helper()
	flagged := made.AddDate(0, 0, -1).UTC()
	suspects := []indexcopy.Suspect{{
		Ecosystem: indexcopy.NPM, Name: "express", Version: "4.19.2", Review: "R-9",
		Flagged: flagged.Format("2006-01-02"), Until: flagged.AddDate(0, 0, 14).Format("2006-01-02"),
		Note: "Obfuscated code that starts a shell.",
	}}
	var file bytes.Buffer
	if err := indexcopy.WriteSuspicious(&file, indexcopy.Head{Made: made, Seq: uint64(made.Unix())}, suspects, key); err != nil {
		t.Fatal(err)
	}
	return file.Bytes()
}

func TestSkimFailsOnTheLevelAskedFor(t *testing.T) {
	index := in(t, map[string]string{"package-lock.json": lockWith("10.1.3")})
	list := filepath.Join(t.TempDir(), "suspicious")
	if err := os.WriteFile(list, listMade(t, time.Now().Add(-time.Hour), trustTestKey(t)), 0o600); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := skimWith("--index", index, "--suspicious", list)
	if code != exitClear || !strings.Contains(stdout, "! express@4.19.2          suspicious, not proven\n") || !strings.HasSuffix(stdout, "0 compromised. 1 suspicious, for review. Exit code 0.\n") || stderr != "" {
		t.Errorf("for review: exit %d\n%s\n%s", code, stdout, stderr)
	}
	if code, stdout, _ := skimWith("--index", index, "--suspicious", list, "--fail-on", "suspicious"); code != exitFinding || !strings.HasSuffix(stdout, "Exit code 1.\n") {
		t.Errorf("failing on suspicious: exit %d\n%s", code, stdout)
	}
	if code, _, _ := skimWith("--index", index, "--suspicious", list, "--fail-on=confirmed"); code != exitClear {
		t.Errorf("failing on confirmed, said: exit %d", code)
	}

	if code, stdout, _ := skimWith("--index", index); code != exitClear || strings.Contains(stdout, "under review") {
		t.Errorf("offline, failing on confirmed: exit %d\n%s", code, stdout)
	}
	code, stdout, _ = skimWith("--index", index, "--fail-on", "suspicious")
	if code != exitNotChecked || !strings.Contains(stdout, "? releases under review were not looked for, and --fail-on suspicious asks for them: --index names a file and no request is made, so the list is named the same way: --suspicious FILE\n") {
		t.Errorf("offline, failing on suspicious: exit %d\n%s", code, stdout)
	}

	if err := os.WriteFile(list, []byte("not a list"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = skimWith("--index", index, "--suspicious", list)
	if code != exitClear || stderr != "blackmere skim: releases under review were not looked for: the suspicious list in "+list+" could not be used: the suspicious list is not signed by a key this program trusts.\n" {
		t.Errorf("a list that is not one: exit %d\n%s", code, stderr)
	}
	if _, without, _ := skimWith("--index", index); stdout != without {
		t.Errorf("a list that is not one, the report:\n%s\nwith no list:\n%s", stdout, without)
	}

	for _, args := range [][]string{{"--fail-on", "all"}, {"--fail-on"}, {"--suspicious", list, "--suspicious-url", "https://example.com/l"}} {
		if code, _, stderr := skimWith(append([]string{"--index", index}, args...)...); code != exitNotChecked || !strings.Contains(stderr, "Usage:") {
			t.Errorf("%v: exit %d, %q", args, code, stderr)
		}
	}
	if _, _, stderr := skimWith("--fail-on", "all"); !strings.Contains(stderr, `--fail-on is confirmed or suspicious: "all" is neither`) {
		t.Errorf("a level that is not one: %q", stderr)
	}
}

func TestSkimFetchesTheListBesideTheCopy(t *testing.T) {
	in(t, map[string]string{"package-lock.json": lockWith("10.1.3")})
	key := trustTestKey(t)
	served := map[string][]byte{
		"/index/v1/copy":       copyMade(t, time.Now().Add(-time.Minute), key),
		"/index/v1/suspicious": listMade(t, time.Now().Add(-time.Minute), key),
	}
	limited := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limited && r.URL.Path == "/index/v1/suspicious" {
			w.Header().Set("RateLimit-Policy", `"index";q=100;w=3600`)
			w.Header().Set("Retry-After", "600")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if _, err := w.Write(served[r.URL.Path]); err != nil {
			t.Errorf("the test server could not answer: %v", err)
		}
	}))
	defer server.Close()
	t.Setenv("BLACKMERE_INDEX_URL", server.URL+"/index/v1/copy")
	t.Setenv("BLACKMERE_SUSPICIOUS_URL", server.URL+"/index/v1/suspicious")

	code, stdout, stderr := skimWith("--json")
	var report struct {
		ForReview []struct {
			Name, Level, Why string
		} `json:"for_review"`
		List struct {
			Releases int `json:"releases"`
		} `json:"suspicious_list"`
		FailOn   string `json:"fail_on"`
		ExitCode int    `json:"exit_code"`
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("%v\n%s", err, stdout)
	}
	if code != exitClear || report.List.Releases != 1 || len(report.ForReview) != 1 || report.ForReview[0].Name != "express" || report.ForReview[0].Level != "suspicious" || report.FailOn != "confirmed" || stderr != "" {
		t.Errorf("fetched: exit %d, %+v, %q", code, report, stderr)
	}

	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	limited = true
	code, stdout, stderr = skimWith()
	if code != exitClear || stderr != "blackmere skim: releases under review were not looked for: the suspicious list could not be reached (this address has asked for the Index's files 100 times in an hour, the most one address may; it may ask again in 10 minutes).\n" {
		t.Errorf("limited: exit %d\n%s", code, stderr)
	}
	if strings.Contains(stdout, "review") || !strings.HasSuffix(stdout, "\n0 compromised. Exit code 0.\n") {
		t.Errorf("limited, the report:\n%s", stdout)
	}
}

func TestInstallHookWithTheLevel(t *testing.T) {
	in(t, map[string]string{"package-lock.json": lockWith("10.1.3")})
	if err := os.Mkdir(".git", 0o755); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := skimWith("--install-hook", "--fail-on", "suspicious")
	if code != exitClear || !strings.Contains(stdout, "pins a known compromise or a release under review.") || !strings.Contains(stdout, `"blackmere skim --hook --fail-on suspicious"`) {
		t.Errorf("installing: exit %d, %q, %q", code, stdout, stderr)
	}
	written, err := os.ReadFile(filepath.Join(".git", "hooks", "pre-commit"))
	if err != nil || !strings.HasSuffix(string(written), "exec blackmere skim --hook --fail-on suspicious\n") {
		t.Errorf("the hook is %q (%v)", written, err)
	}

	if code, _, stderr := skimWith("--install-hook"); code != exitNotChecked || !strings.Contains(stderr, "does not change it") {
		t.Errorf("the other level over it: exit %d, %q", code, stderr)
	}
}
