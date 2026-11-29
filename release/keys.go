package release

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	PrivateKeyFile = "release-key.pem"
	PublicKeyFile  = "release-key.pub.pem"
)

func GenerateKey(dir string) (*ecdsa.PublicKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("making a key: %w", err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("writing the key: %w", err)
	}
	defer clear(private)
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("writing the key: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("the folder for the key: %w", err)
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	defer clear(privatePEM)
	if err := writeNew(filepath.Join(dir, PrivateKeyFile), privatePEM, 0o600); err != nil {
		return nil, fmt.Errorf("%w (a key is never written over)", err)
	}
	if err := writeNew(filepath.Join(dir, PublicKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}), 0o644); err != nil {
		return nil, fmt.Errorf("%w (a key is never written over)", err)
	}
	return &key.PublicKey, nil
}

func writeNew(path string, data []byte, mode os.FileMode) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	defer func() {
		if closeErr := f.Close(); err == nil && closeErr != nil {
			err = fmt.Errorf("%s: %w", path, closeErr)
		}
	}()

	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func ReadPrivateKey(path string) (key *ecdsa.PrivateKey, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("the key: %w", err)
	}
	defer func() {
		if closeErr := f.Close(); err == nil && closeErr != nil {
			key, err = nil, fmt.Errorf("the key: %w", closeErr)
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("the key: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("the key %s is not a file", path)
	}
	if perm := info.Mode().Perm(); perm&^0o600 != 0 {
		return nil, fmt.Errorf("the key %s has mode %04o, more than 0600: only its owner may read it (chmod 600 %s)", path, perm, path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, fmt.Errorf("the key: %w", err)
	}
	defer clear(data)
	if len(data) > maxKeyFile {
		return nil, fmt.Errorf("the key %s is larger than any key file", path)
	}
	key, err = parsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("the key %s: %w", path, err)
	}
	return key, nil
}

func parsePrivateKey(data []byte) (*ecdsa.PrivateKey, error) {
	var found *pem.Block
	rest := data
	for {
		block, after := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = after
		switch block.Type {
		case "EC PARAMETERS":

		case "PRIVATE KEY", "EC PRIVATE KEY":
			if found != nil {
				return nil, errors.New("it holds more than one key")
			}
			found = block
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("it is encrypted, and is not read here: sign with openssl where the key is kept")
		default:
			return nil, fmt.Errorf("it holds a %q block, which is not a private key", block.Type)
		}
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("it has something in it that is not PEM")
	}
	if found == nil {
		return nil, errors.New("it holds no private key in PEM")
	}
	defer clear(found.Bytes)
	var parsed any
	var err error
	if found.Type == "PRIVATE KEY" {
		parsed, err = x509.ParsePKCS8PrivateKey(found.Bytes)
	} else {
		parsed, err = x509.ParseECPrivateKey(found.Bytes)
	}
	if err != nil {
		return nil, fmt.Errorf("it cannot be read as a %s: %w", found.Type, err)
	}
	switch key := parsed.(type) {
	case *ecdsa.PrivateKey:
		if key.Curve != elliptic.P256() {
			return nil, fmt.Errorf("it is an ECDSA key on %s; a release key is on P-256", key.Curve.Params().Name)
		}
		return key, nil
	default:
		return nil, fmt.Errorf("it is %s; a release key is ECDSA on P-256", kindOf(parsed))
	}
}

func ReadPublicKey(path string) (*ecdsa.PublicKey, error) {
	data, err := readSmall(path, maxKeyFile)
	if err != nil {
		return nil, fmt.Errorf("the public key: %w", err)
	}
	key, err := ParsePublicKey(data)
	if err != nil {
		return nil, fmt.Errorf("the public key %s: %w", path, err)
	}
	return key, nil
}

func ParsePublicKey(data []byte) (*ecdsa.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, errors.New("it holds no key in PEM")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("it holds more than one key, or something that is not PEM")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("it holds a %q block; the public half of a release key is a \"PUBLIC KEY\"", block.Type)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("it cannot be read as a public key: %w", err)
	}
	switch key := parsed.(type) {
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() {
			return nil, fmt.Errorf("it is an ECDSA key on %s; a release key is on P-256", key.Curve.Params().Name)
		}
		return key, nil
	default:
		return nil, fmt.Errorf("it is %s; a release key is ECDSA on P-256", kindOf(parsed))
	}
}

func PublicKeyPEM(key *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("writing the public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func Fingerprint(key *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", fmt.Errorf("reading the public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

func kindOf(key any) string {
	switch key.(type) {
	case ed25519.PrivateKey, ed25519.PublicKey:
		return "an Ed25519 key"
	case *rsa.PrivateKey, *rsa.PublicKey:
		return "an RSA key"
	}
	return "a key of another kind"
}
