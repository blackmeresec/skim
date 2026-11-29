package e2e

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"blackmere.dev/skim/indexcopy"
)

func theList(t *testing.T, seq uint64, key ed25519.PrivateKey) []byte {
	t.Helper()
	made := time.Now().Add(-time.Hour).UTC()
	flagged := made.AddDate(0, 0, -2)
	suspects := []indexcopy.Suspect{{
		Ecosystem: indexcopy.NPM, Name: "lodash", Version: "4.17.21", Review: "BLACKMERE-WATCH-npm-e2e",
		Flagged: flagged.Format("2006-01-02"), Until: flagged.AddDate(0, 0, 14).Format("2006-01-02"),
		Note: "A test release: obfuscated code that starts a shell.",
	}}
	var file bytes.Buffer
	if err := indexcopy.WriteSuspicious(&file, indexcopy.Head{Made: made, Seq: seq}, suspects, key); err != nil {
		t.Fatal(err)
	}
	return file.Bytes()
}

func TestTheSuspiciousListAndTheLevelToFailOn(t *testing.T) {
	dir := project(t, map[string]string{"pnpm-lock.yaml": "lockfile/pnpmlock/testdata/v9-node-ipc.yaml"})
	home := t.TempDir()
	copies := newServer(t, theCopy(t, 20, testKey))
	lists := newServer(t, theList(t, 5, testKey))
	env := []string{"BLACKMERE_INDEX_URL=" + copies.URL + "/index/v1/copy", "BLACKMERE_SUSPICIOUS_URL=" + lists.URL + "/index/v1/suspicious"}

	got := skim(t, dir, home, env)
	if got.code != 1 || !strings.Contains(got.stdout, "✗ node-ipc@10.1.1         compromised\n") || !strings.Contains(got.stdout, "! lodash@4.17.21          suspicious, not proven\n  why                     A test release: obfuscated code that starts a shell.\n") || got.stderr != "" {
		t.Fatalf("both levels: exit %d\n%s\n%s", got.code, got.stdout, got.stderr)
	}
	if !strings.HasSuffix(got.stdout, "1 compromised. 1 suspicious, for review. Exit code 1.\n") {
		t.Errorf("the last line:\n%s", got.stdout)
	}
	if asked := lists.asked(); len(asked) != 1 || asked[0].URL.Path != "/index/v1/suspicious" || asked[0].Header.Get("User-Agent") != "blackmere/0.0.0-e2e" {
		t.Fatalf("the list was asked for %d times", len(asked))
	}

	clean := project(t, map[string]string{"pnpm-lock.yaml": "=lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: 4.17.21\n        version: 4.17.21\n\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-aaaa}\n\nsnapshots:\n  lodash@4.17.21: {}\n"})
	if got := skim(t, clean, home, env); got.code != 0 || !strings.HasSuffix(got.stdout, "0 compromised. 1 suspicious, for review. Exit code 0.\n") {
		t.Errorf("for review alone: exit %d\n%s\n%s", got.code, got.stdout, got.stderr)
	}
	if got := skim(t, clean, home, env, "--fail-on", "suspicious"); got.code != 1 {
		t.Errorf("failing on suspicious: exit %d\n%s", got.code, got.stdout)
	}
	if len(lists.asked()) != 1 || len(copies.asked()) != 1 {
		t.Errorf("asked again within the hour: %d and %d requests", len(lists.asked()), len(copies.asked()))
	}

	asJSON := skim(t, clean, home, env, "--json", "--fail-on", "suspicious")
	var report struct {
		ForReview []struct {
			Name             string   `json:"name"`
			Level            string   `json:"level"`
			Records          []string `json:"records"`
			UnderReviewUntil string   `json:"under_review_until"`
		} `json:"for_review"`
		FailOn   string `json:"fail_on"`
		ExitCode int    `json:"exit_code"`
	}
	if err := json.Unmarshal([]byte(asJSON.stdout), &report); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, asJSON.stdout)
	}
	if asJSON.code != 1 || report.ExitCode != 1 || report.FailOn != "suspicious" || len(report.ForReview) != 1 || report.ForReview[0].Level != "suspicious" || report.ForReview[0].Records[0] != "BLACKMERE-WATCH-npm-e2e" || report.ForReview[0].UnderReviewUntil == "" {
		t.Errorf("as JSON: exit %d, %+v", asJSON.code, report)
	}

	lists.serve(theCopy(t, 30, testKey))
	fresh := t.TempDir()
	if got := skim(t, clean, fresh, env, "--fail-on", "suspicious"); got.code != 2 || !strings.Contains(got.stdout, "releases under review were not looked for, and --fail-on suspicious asks for them: what the suspicious list's address served was refused: the suspicious list is not signed by a key this program trusts") {
		t.Errorf("the copy as the list, nothing kept: exit %d\n%s", got.code, got.stdout)
	}
}
