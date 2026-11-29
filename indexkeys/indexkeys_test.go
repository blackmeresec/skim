package indexkeys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

func TestTheKeysAreKeys(t *testing.T) {
	trusted, err := Trusted()
	if err != nil {
		t.Fatalf("the keys built in: %v", err)
	}
	if len(trusted) == 0 || len(trusted) != len(keys) {
		t.Fatalf("%d keys for %d written", len(trusted), len(keys))
	}
	for i, key := range trusted {
		if len(key) != ed25519.PublicKeySize {
			t.Errorf("key %d is %d bytes", i, len(key))
		}
	}
}

func TestAnExtraKeyComesLast(t *testing.T) {
	seed := sha256.Sum256([]byte("indexkeys test key"))
	public := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	trusted, err := Trusted(base64.StdEncoding.EncodeToString(public))
	if err != nil {
		t.Fatal(err)
	}
	if len(trusted) != len(keys)+1 || !bytes.Equal(trusted[len(trusted)-1], public) {
		t.Errorf("the extra key is not the last of %d", len(trusted))
	}

	again, err := Trusted()
	if err != nil {
		t.Fatal(err)
	}
	for i := range again {
		if !bytes.Equal(again[i], trusted[i]) {
			t.Errorf("key %d changed when an extra one was given", i)
		}
	}
}

func TestAnExtraKeyThatIsNotAKeyIsRefused(t *testing.T) {
	for _, extra := range []string{
		"",
		"not base64 at all",
		base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize-1)),
		base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize+1)),
	} {
		if trusted, err := Trusted(extra); err == nil {
			t.Errorf("%q was taken for a key: %d keys", extra, len(trusted))
		}
	}
}
