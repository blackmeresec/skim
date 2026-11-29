package release

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func pemOf(t *testing.T, kind string, der []byte) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func pkcs8(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pemOf(t, "PRIVATE KEY", der)
}

func pkix(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pemOf(t, "PUBLIC KEY", der)
}

func keyFile(t *testing.T, data []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGenerateKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	public, err := GenerateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ReadPrivateKey(filepath.Join(dir, PrivateKeyFile))
	if err != nil {
		t.Fatalf("the key just made: %v", err)
	}
	if !private.PublicKey.Equal(public) {
		t.Error("the private half read back is not the one made")
	}
	read, err := ReadPublicKey(filepath.Join(dir, PublicKeyFile))
	if err != nil || !read.Equal(public) {
		t.Errorf("the public half: %v", err)
	}
	for name, want := range map[string]os.FileMode{PrivateKeyFile: 0o600, PublicKeyFile: 0o644} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v (%v)", name, info.Mode().Perm(), want, err)
		}
	}

	if _, err := GenerateKey(dir); err == nil || !strings.Contains(err.Error(), "never written over") {
		t.Errorf("a second key in the same folder: %v", err)
	}
	again, err := ReadPrivateKey(filepath.Join(dir, PrivateKeyFile))
	if err != nil || !again.Equal(private) {
		t.Errorf("the first key changed: %v", err)
	}
}

func TestReadPrivateKey(t *testing.T) {
	key := newKey(t)
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	params := pemOf(t, "EC PARAMETERS", []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07})
	for name, data := range map[string][]byte{
		"PKCS#8":                   pkcs8(t, key),
		"SEC1":                     pemOf(t, "EC PRIVATE KEY", sec1),
		"SEC1 with its parameters": append(append([]byte{}, params...), pemOf(t, "EC PRIVATE KEY", sec1)...),
	} {
		got, err := ReadPrivateKey(keyFile(t, data, 0o600))
		if err != nil || !got.Equal(key) {
			t.Errorf("%s: %v", name, err)
		}
	}

	if _, err := ReadPrivateKey(keyFile(t, pkcs8(t, key), 0o400)); err != nil {
		t.Errorf("mode 0400: %v", err)
	}

	ed, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil || ed == nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384sec1, err := x509.MarshalECPrivateKey(p384)
	if err != nil {
		t.Fatal(err)
	}
	refused := map[string]struct {
		data []byte
		mode os.FileMode
		says string
	}{
		"readable by the group":   {pkcs8(t, key), 0o640, "more than 0600"},
		"readable by everyone":    {pkcs8(t, key), 0o644, "more than 0600"},
		"Ed25519":                 {pkcs8(t, edPrivate), 0o600, "Ed25519"},
		"RSA":                     {pkcs8(t, rsaKey), 0o600, "RSA"},
		"P-384":                   {pkcs8(t, p384), 0o600, "P-384"},
		"P-384, SEC1":             {pemOf(t, "EC PRIVATE KEY", p384sec1), 0o600, "P-384"},
		"encrypted":               {pemOf(t, "ENCRYPTED PRIVATE KEY", []byte("x")), 0o600, "encrypted"},
		"a public key":            {pkix(t, &key.PublicKey), 0o600, "not a private key"},
		"two keys":                {append(pkcs8(t, key), pkcs8(t, key)...), 0o600, "more than one key"},
		"something after the key": {append(pkcs8(t, key), "and more"...), 0o600, "not PEM"},
		"nothing":                 {nil, 0o600, "no private key"},
		"not a key at all":        {[]byte("hello\n"), 0o600, "not PEM"},
		"a block that is not DER": {pemOf(t, "PRIVATE KEY", []byte("x")), 0o600, "cannot be read"},
		"larger than any key":     {bytes.Repeat([]byte("a"), maxKeyFile+1), 0o600, "larger than any key file"},
	}
	for name, tc := range refused {
		_, err := ReadPrivateKey(keyFile(t, tc.data, tc.mode))
		if err == nil || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %v, want it to say %q", name, err, tc.says)
		}
	}
	if _, err := ReadPrivateKey(t.TempDir()); err == nil {
		t.Error("a folder was read as a key")
	}
}

func TestReadPublicKey(t *testing.T) {
	key := newKey(t)
	got, err := ReadPublicKey(keyFile(t, pkix(t, &key.PublicKey), 0o644))
	if err != nil || !got.Equal(&key.PublicKey) {
		t.Fatalf("P-256: %v", err)
	}
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		data []byte
		says string
	}{
		"Ed25519":           {pkix(t, ed), "Ed25519"},
		"RSA":               {pkix(t, &rsaKey.PublicKey), "RSA"},
		"P-384":             {pkix(t, &p384.PublicKey), "P-384"},
		"the private half":  {pkcs8(t, key), "\"PRIVATE KEY\""},
		"two keys":          {append(pkix(t, &key.PublicKey), pkix(t, &key.PublicKey)...), "more than one key"},
		"nothing":           {nil, "no key"},
		"a block not DER":   {pemOf(t, "PUBLIC KEY", []byte("x")), "cannot be read"},
		"not a key at all":  {[]byte("hello\n"), "no key"},
		"larger than a key": {bytes.Repeat([]byte("a"), maxKeyFile+1), "larger than it can be"},
	} {
		_, err := ReadPublicKey(keyFile(t, tc.data, 0o644))
		if err == nil || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %v, want it to say %q", name, err, tc.says)
		}
	}
}

func TestPublicKeyPEMAndFingerprint(t *testing.T) {
	key := newKey(t)
	written, err := PublicKeyPEM(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	read, err := ParsePublicKey(written)
	if err != nil || !read.Equal(&key.PublicKey) {
		t.Fatalf("written and read back: %v", err)
	}
	again, err := PublicKeyPEM(read)
	if err != nil || !bytes.Equal(again, written) {
		t.Errorf("the same key gave other bytes: %v", err)
	}
	fingerprint, err := Fingerprint(&key.PublicKey)
	if err != nil || len(fingerprint) != 64 {
		t.Errorf("fingerprint %q: %v", fingerprint, err)
	}
	other, err := Fingerprint(&newKey(t).PublicKey)
	if err != nil || other == fingerprint {
		t.Errorf("two keys, one fingerprint: %v", err)
	}
}
