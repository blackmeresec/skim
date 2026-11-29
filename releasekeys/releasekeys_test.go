package releasekeys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"testing"

	"blackmere.dev/skim/release"
)

func TestTheKeyIsTheReleaseKey(t *testing.T) {
	keys, err := Trusted()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 {
		t.Fatalf("%d keys are trusted, want the one", len(keys))
	}
	fingerprint, err := release.Fingerprint(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	if fingerprint != "8ba12bf7a79c773ffb7ce7b05af62d7690cbeb401c3f62e096c77eab3bf5a9ce" {
		t.Errorf("the key's fingerprint is %s", fingerprint)
	}
}

func encode(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestAnExtraKeyComesLast(t *testing.T) {
	extra, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := Trusted(encode(t, &extra.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || !keys[1].Equal(&extra.PublicKey) {
		t.Errorf("the extra key is not the last of %d", len(keys))
	}
}

func TestAnExtraKeyThatIsNotAP256KeyIsRefused(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string]string{
		"not base64":   "not a key at all",
		"not DER":      base64.StdEncoding.EncodeToString([]byte("nothing")),
		"P-384":        encode(t, &p384.PublicKey),
		"Ed25519":      encode(t, public),
		"empty string": "",
	} {
		if _, err := Trusted(extra); err == nil {
			t.Errorf("%s: taken as a release key", name)
		}
	}
}
