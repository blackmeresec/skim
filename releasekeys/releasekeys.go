package releasekeys

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
)

var keys = []string{
	"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAESF7q5WeVmaP+2GmyUHZzpWgY+y+EyXuJQIT71B/YKvlgsqeWOZzz0FyxOC5hSJsDUv5073My28QQoiBSb1RZbA==",
}

func Trusted(extra ...string) ([]*ecdsa.PublicKey, error) {
	trusted := make([]*ecdsa.PublicKey, 0, len(keys)+len(extra))
	for _, set := range [][]string{keys, extra} {
		for _, encoded := range set {
			key, err := parse(encoded)
			if err != nil {
				return nil, err
			}
			trusted = append(trusted, key)
		}
	}
	return trusted, nil
}

var errNotAKey = errors.New("this program was built with a release key that is not an ECDSA P-256 key")

func parse(encoded string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errNotAKey
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errNotAKey
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve.Params().Name != "P-256" {
		return nil, errNotAKey
	}
	return key, nil
}
