package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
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
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"blackmere.dev/skim/release"
)

func build(t *testing.T, dir, version string, releaseKey *ecdsa.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(releaseKey)
	if err != nil {
		t.Fatal(err)
	}
	indexKey := base64.StdEncoding.EncodeToString(testKey.Public().(ed25519.PublicKey))
	out := filepath.Join(dir, "blackmere")
	command := exec.Command("go", "build", "-o", out, "-ldflags",
		"-X main.version="+version+" -X main.testIndexKey="+indexKey+" -X main.testReleaseKey="+base64.StdEncoding.EncodeToString(der),
		"./cmd/blackmere")
	command.Dir = ".."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("building %s: %v\n%s", version, err, output)
	}
	return out
}

func releaseServer(t *testing.T, key *ecdsa.PrivateKey, programFile string) *httptest.Server {
	t.Helper()
	name, ok := release.ProgramFor(runtime.GOOS, runtime.GOARCH)
	if !ok {
		t.Skipf("the releases have no program for %s, %s", runtime.GOOS, runtime.GOARCH)
	}
	program, err := os.ReadFile(programFile)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(program)
	sums := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), name))
	digest := sha256.Sum256(sums)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"/index/v1/copy":                      theCopy(t, 30, testKey),
		"/index/v1/suspicious":                theList(t, 6, testKey),
		"/releases/latest.txt":                []byte("0.2.0\n"),
		"/releases/0.2.0/" + release.SumsFile: sums,
		"/releases/0.2.0/" + release.SigFile:  signature,
		"/releases/0.2.0/" + name:             program,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if _, err := w.Write(data); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func in(t *testing.T, path, dir, home string, env []string, args ...string) run {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, path, args...)
	command.Dir = dir

	command.Env = append([]string{"HOME=" + home, "XDG_CACHE_HOME=" + filepath.Join(home, "cache"), "BLACKMERE_SUSPICIOUS_URL=http://127.0.0.1:1/nobody"}, env...)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		if _, exited := err.(*exec.ExitError); !exited {
			t.Fatalf("the program could not be run: %v", err)
		}
	}
	return run{code: command.ProcessState.ExitCode(), stdout: stdout.String(), stderr: stderr.String()}
}

func versionOf(t *testing.T, path, home string) string {
	t.Helper()
	got := in(t, path, t.TempDir(), home, nil, "version")
	line, _, found := strings.Cut(got.stdout, "\n")
	if !found {
		t.Fatalf("version said %q", got.stdout)
	}
	return line
}

func TestTheProgramUpdatesItselfWhenAsked(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newer := build(t, t.TempDir(), "0.2.0", &key.PublicKey)
	server := releaseServer(t, key, newer)
	installed := build(t, t.TempDir(), "0.1.0", &key.PublicKey)
	home := t.TempDir()
	env := []string{"BLACKMERE_RELEASE_URL=" + server.URL + "/releases"}

	if got := in(t, installed, home, home, env, "update", "--check"); got.code != 0 || got.stdout != "blackmere 0.2.0 is out; this is 0.1.0. \"blackmere update\" updates it.\n" {
		t.Fatalf("update --check: exit %d, %q, %q", got.code, got.stdout, got.stderr)
	}
	if v := versionOf(t, installed, home); !strings.HasPrefix(v, "blackmere 0.1.0 ") {
		t.Fatalf("--check changed the program: %s", v)
	}
	if got := in(t, installed, home, home, env, "update"); got.code != 0 || got.stdout != "Updated blackmere from 0.1.0 to 0.2.0.\n" {
		t.Fatalf("update: exit %d, %q, %q", got.code, got.stdout, got.stderr)
	}
	if v := versionOf(t, installed, home); !strings.HasPrefix(v, "blackmere 0.2.0 ") {
		t.Errorf("after the update the program says %s", v)
	}
	if got := in(t, installed, home, home, env, "update"); got.code != 0 || got.stdout != "blackmere is up to date (0.2.0).\n" {
		t.Errorf("update again: exit %d, %q, %q", got.code, got.stdout, got.stderr)
	}
}

func TestTheProgramUpdatesItselfAfterARun(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newer := build(t, t.TempDir(), "0.2.0", &key.PublicKey)
	server := releaseServer(t, key, newer)
	dir := project(t, map[string]string{"package-lock.json": "lockfile/npmlock/testdata/v3-node-ipc.json"})
	env := []string{"BLACKMERE_RELEASE_URL=" + server.URL + "/releases", "BLACKMERE_INDEX_URL=" + server.URL + "/index/v1/copy", "BLACKMERE_SUSPICIOUS_URL=" + server.URL + "/index/v1/suspicious"}

	untouched := build(t, t.TempDir(), "0.1.0", &key.PublicKey)
	off := in(t, untouched, dir, t.TempDir(), append(env, "BLACKMERE_NO_UPDATE=1"), "skim")
	if off.code != 1 || off.stderr != "" {
		t.Fatalf("with updates off: exit %d\n%s\n%s", off.code, off.stdout, off.stderr)
	}
	if v := versionOf(t, untouched, t.TempDir()); !strings.HasPrefix(v, "blackmere 0.1.0 ") {
		t.Errorf("with updates off the program became %s", v)
	}

	installed := build(t, t.TempDir(), "0.1.0", &key.PublicKey)
	home := t.TempDir()
	got := in(t, installed, dir, home, env, "skim")
	if got.code != off.code || got.stdout != off.stdout {
		t.Errorf("the result changed: exit %d against %d\n%s", got.code, off.code, got.stdout)
	}
	if got.stderr != "blackmere: updated from 0.1.0 to 0.2.0; the next run uses it.\n" {
		t.Errorf("it said %q", got.stderr)
	}
	if v := versionOf(t, installed, home); !strings.HasPrefix(v, "blackmere 0.2.0 ") {
		t.Errorf("after the run the program says %s", v)
	}

	inCI := build(t, t.TempDir(), "0.1.0", &key.PublicKey)
	ci := in(t, inCI, dir, t.TempDir(), append(env, "CI=true"), "skim")
	if ci.stderr != "" || ci.stdout != off.stdout {
		t.Errorf("in CI: %q", ci.stderr)
	}
	if v := versionOf(t, inCI, t.TempDir()); !strings.HasPrefix(v, "blackmere 0.1.0 ") {
		t.Errorf("in CI the program became %s", v)
	}
}
