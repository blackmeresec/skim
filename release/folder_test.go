package release

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sumOf(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func folder(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	names := make([]string, 0, len(files))
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var sums []string
	for _, name := range names {
		sums = append(sums, sumOf(files[name])+"  "+name+"\n")
	}
	if err := os.WriteFile(filepath.Join(dir, SumsFile), []byte(strings.Join(sums, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

var someFiles = map[string]string{
	"blackmere-linux-amd64": "a program",
	"blackmere-linux-arm64": "another program",
	"install.sh":            "#!/bin/sh\n",
	"RELEASE.md":            "# notes\n",
}

func signAsIs(t *testing.T, dir string, key *ecdsa.PrivateKey) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, SumsFile))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SigFile), signature, 0o644); err != nil {
		t.Fatal(err)
	}
}

func changeOneByte(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)/2] ^= 0x01
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSignThenVerify(t *testing.T) {
	key := newKey(t)
	dir := folder(t, someFiles)
	if err := Sign(dir, key); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	sums, err := Verify(dir, &key.PublicKey)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(sums) != len(someFiles) || sums[0].Name != "RELEASE.md" {
		t.Errorf("sums: %+v", sums)
	}

	if err := Sign(dir, key); err != nil {
		t.Fatalf("Sign again: %v", err)
	}
	if _, err := Verify(dir, &key.PublicKey); err != nil {
		t.Fatalf("Verify after signing again: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(someFiles)+2 {
		t.Errorf("%d files in the folder after signing (%v)", len(entries), err)
	}
}

func TestVerifyRefuses(t *testing.T) {
	key := newKey(t)
	signed := func(t *testing.T) string {
		t.Helper()
		dir := folder(t, someFiles)
		if err := Sign(dir, key); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	cases := map[string]struct {
		change func(t *testing.T, dir string)
		key    *ecdsa.PublicKey
		says   string
	}{
		"one byte of a program changed": {
			change: func(t *testing.T, dir string) { changeOneByte(t, filepath.Join(dir, "blackmere-linux-amd64")) },
			says:   "blackmere-linux-amd64 does not have the checksum",
		},
		"one byte of SHA256SUMS changed": {
			change: func(t *testing.T, dir string) { changeOneByte(t, filepath.Join(dir, SumsFile)) },
			says:   ErrSignature.Error(),
		},
		"one byte of the signature changed": {
			change: func(t *testing.T, dir string) { changeOneByte(t, filepath.Join(dir, SigFile)) },
			says:   ErrSignature.Error(),
		},
		"the signature cut short": {
			change: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, SigFile), []byte{0x30, 0x02}, 0o644); err != nil {
					t.Fatal(err)
				}
			},
			says: ErrSignature.Error(),
		},
		"no signature": {
			change: func(t *testing.T, dir string) {
				if err := os.Remove(filepath.Join(dir, SigFile)); err != nil {
					t.Fatal(err)
				}
			},
			says: SigFile,
		},
		"a program changed and SHA256SUMS changed to match": {
			change: func(t *testing.T, dir string) {
				path := filepath.Join(dir, "blackmere-linux-amd64")
				if err := os.WriteFile(path, []byte("another thing"), 0o755); err != nil {
					t.Fatal(err)
				}
				sums, err := os.ReadFile(filepath.Join(dir, SumsFile))
				if err != nil {
					t.Fatal(err)
				}
				changed := strings.Replace(string(sums), sumOf("a program"), sumOf("another thing"), 1)
				if err := os.WriteFile(filepath.Join(dir, SumsFile), []byte(changed), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			says: ErrSignature.Error(),
		},
		"a file added that SHA256SUMS does not name": {
			change: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, "blackmere-extra"), []byte("x"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
			says: "blackmere-extra is in the folder",
		},
		"a folder added": {
			change: func(t *testing.T, dir string) {
				if err := os.Mkdir(filepath.Join(dir, "more"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
			says: "more is in the folder",
		},
		"a file SHA256SUMS names, gone": {
			change: func(t *testing.T, dir string) {
				if err := os.Remove(filepath.Join(dir, "install.sh")); err != nil {
					t.Fatal(err)
				}
			},
			says: "names install.sh",
		},
		"a file SHA256SUMS names, made a link": {
			change: func(t *testing.T, dir string) {
				elsewhere := filepath.Join(t.TempDir(), "install.sh")
				if err := os.WriteFile(elsewhere, []byte(someFiles["install.sh"]), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(dir, "install.sh")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(elsewhere, filepath.Join(dir, "install.sh")); err != nil {
					t.Fatal(err)
				}
			},
			says: "not a file",
		},
		"another key": {
			key:  &newKey(t).PublicKey,
			says: ErrSignature.Error(),
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := signed(t)
			if tc.change != nil {
				tc.change(t, dir)
			}
			pub := &key.PublicKey
			if tc.key != nil {
				pub = tc.key
			}
			_, err := Verify(dir, pub)
			if err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("Verify: %v, want it to say %q", err, tc.says)
			}
		})
	}

	if _, err := Verify(t.TempDir(), &key.PublicKey); err == nil {
		t.Error("an empty folder verified")
	}
}

func TestALineWithAPathIsRefused(t *testing.T) {
	key := newKey(t)
	outside := t.TempDir()
	dir := filepath.Join(outside, "release")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "x"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../x", "/etc/passwd", "a/b", `a\b`, ".x", "..", ".", "-x", "x y", "x\r", strings.Repeat("a", 129)} {
		line := sumOf("x") + "  " + name + "\n"
		if err := os.WriteFile(filepath.Join(dir, SumsFile), []byte(line), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := Sign(dir, key); err == nil {
			t.Errorf("%q: signed", name)
		}
		if _, err := os.Stat(filepath.Join(dir, SigFile)); err == nil {
			t.Errorf("%q: a signature was written", name)
		}

		signAsIs(t, dir, key)
		_, err := Verify(dir, &key.PublicKey)
		if err == nil || !strings.Contains(err.Error(), "not a plain file name") {
			t.Errorf("%q: %v", name, err)
		}
		if err := os.Remove(filepath.Join(dir, SigFile)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParseSums(t *testing.T) {
	good := sumOf("a") + "  blackmere-linux-amd64\n" + sumOf("b") + "  install.sh\n"
	sums, err := ParseSums([]byte(good))
	if err != nil || len(sums) != 2 || sums[1].Name != "install.sh" || sums[0].SHA256 != sumOf("a") {
		t.Fatalf("%+v, %v", sums, err)
	}
	bad := map[string]string{
		"empty":                  "",
		"no end of line":         strings.TrimSuffix(good, "\n"),
		"an empty line":          good + "\n",
		"one space":              sumOf("a") + " x\n",
		"binary mode":            sumOf("a") + " *x\n",
		"upper case":             strings.ToUpper(sumOf("a")) + "  x\n",
		"a short sum":            sumOf("a")[:63] + "  x\n",
		"no name":                sumOf("a") + "  \n",
		"Windows line ends":      sumOf("a") + "  x\r\n",
		"a name twice":           sumOf("a") + "  x\n" + sumOf("b") + "  x\n",
		"naming SHA256SUMS":      sumOf("a") + "  SHA256SUMS\n",
		"naming its signature":   sumOf("a") + "  SHA256SUMS.sig\n",
		"larger than any":        strings.Repeat(sumOf("a")+"  x\n", maxSums/67+1),
		"a tab between":          sumOf("a") + "\tx\n",
		"text that is not sums":  "hello\n",
		"a name not ASCII":       sumOf("a") + "  blackmére\n",
		"a name with a NUL":      sumOf("a") + "  x\x00\n",
		"a name with a slash":    sumOf("a") + "  web/skim.wasm\n",
		"a name that climbs out": sumOf("a") + "  ../x\n",
	}
	for name, text := range bad {
		if sums, err := ParseSums([]byte(text)); err == nil {
			t.Errorf("%s: read as %+v", name, sums)
		}
	}
}

func TestErrSignatureIsOne(t *testing.T) {
	key := newKey(t)
	dir := folder(t, someFiles)
	signAsIs(t, dir, newKey(t))
	if _, err := Verify(dir, &key.PublicKey); !errors.Is(err, ErrSignature) {
		t.Errorf("another key's signature: %v", err)
	}
}
