package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"blackmere.dev/skim/release"
)

func runWith(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func aFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var sums []string
	for _, name := range []string{"blackmere-linux-amd64", "install.sh"} {
		content := []byte("the file " + name)
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		sums = append(sums, hex.EncodeToString(sum[:])+"  "+name+"\n")
	}
	if err := os.WriteFile(filepath.Join(dir, release.SumsFile), []byte(strings.Join(sums, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestKeygenSignVerify(t *testing.T) {
	keys := filepath.Join(t.TempDir(), "keys")
	code, stdout, stderr := runWith("keygen", "--out", keys)
	if code != exitDone || !strings.Contains(stdout, "fingerprint ") {
		t.Fatalf("keygen: %d\n%s%s", code, stdout, stderr)
	}
	private, public := filepath.Join(keys, release.PrivateKeyFile), filepath.Join(keys, release.PublicKeyFile)

	dir := aFolder(t)
	if code, stdout, stderr := runWith("sign", "--key", private, dir); code != exitDone || !strings.Contains(stdout, "Signed ") {
		t.Fatalf("sign: %d\n%s%s", code, stdout, stderr)
	}
	if code, stdout, stderr := runWith("verify", "--pub", public, dir); code != exitDone || !strings.Contains(stdout, "holds") {
		t.Fatalf("verify: %d\n%s%s", code, stdout, stderr)
	}

	other := filepath.Join(t.TempDir(), "other")
	if code, _, _ := runWith("keygen", "--out", other); code != exitDone {
		t.Fatal("keygen, another")
	}
	if code, _, stderr := runWith("verify", "--pub", filepath.Join(other, release.PublicKeyFile), dir); code != exitRefused || !strings.Contains(stderr, "does not hold") {
		t.Errorf("verify under another key: %d %s", code, stderr)
	}

	if code, _, stderr := runWith("keygen", "--out", keys); code != exitRefused || !strings.Contains(stderr, "never written over") {
		t.Errorf("keygen over a key: %d %s", code, stderr)
	}

	if err := os.WriteFile(filepath.Join(dir, "extra"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runWith("verify", "--pub", public, dir); code != exitRefused || !strings.Contains(stderr, "extra is in the folder") {
		t.Errorf("verify with a file added: %d %s", code, stderr)
	}
	if code, _, stderr := runWith("sign", "--key", private, dir); code != exitRefused || !strings.Contains(stderr, "not signed") {
		t.Errorf("sign with a file added: %d %s", code, stderr)
	}

	if err := os.Chmod(private, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runWith("sign", "--key", private, aFolder(t)); code != exitRefused || !strings.Contains(stderr, "more than 0600") {
		t.Errorf("sign with a key anyone may read: %d %s", code, stderr)
	}
}

func TestAskedWrongly(t *testing.T) {
	dir := aFolder(t)
	for name, args := range map[string][]string{
		"nothing":                     nil,
		"a command that is not there": {"publish"},
		"keygen with no folder":       {"keygen"},
		"keygen with an argument":     {"keygen", "--out", dir, "more"},
		"sign with no key":            {"sign", dir},
		"sign with no folder":         {"sign", "--key", "k"},
		"sign with two folders":       {"sign", "--key", "k", dir, dir},
		"verify with no key":          {"verify", dir},
		"verify with an option after": {"verify", dir, "--pub", "p"},
		"an option it does not know":  {"verify", "--skip-signature", "--pub", "p", dir},
		"assemble with nothing":       {"assemble"},
		"assemble with no address":    {"assemble", "--programs", dir, "--pub", "p", "--version", "1", "--commit", "c", "--notes", "n", "--image", "i", "--out", "o"},
	} {
		if code, stdout, _ := runWith(args...); code != exitAsked || stdout != "" {
			t.Errorf("%s: exit %d, want %d, and nothing on stdout (%q)", name, code, exitAsked, stdout)
		}
	}
	if code, stdout, _ := runWith("help"); code != exitDone || !strings.Contains(stdout, "Usage: blackmere-release") {
		t.Errorf("help: %d", code)
	}
	if code, stdout, _ := runWith("assemble", "--help"); code != exitDone || !strings.Contains(stdout, "--allow-http") || !strings.Contains(stdout, "for tests") {
		t.Errorf("assemble --help: %d %s", code, stdout)
	}
}

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, errors.New("the pipe is closed") }

func TestASilentSuccessIsNotOne(t *testing.T) {
	if code := run([]string{"keygen", "--out", filepath.Join(t.TempDir(), "k")}, failing{}, failing{}); code != exitRefused {
		t.Errorf("keygen to a closed pipe: exit %d", code)
	}
}
