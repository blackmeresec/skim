package indexkeys

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
)

var keys = []string{
	"pTT59nL4Zs3A9wMYs6Tcplk0FVn7G9ptmTkJSVkX98U=",
}

func Trusted(extra ...string) ([]ed25519.PublicKey, error) {
	trusted := make([]ed25519.PublicKey, 0, len(keys)+len(extra))
	for _, set := range [][]string{keys, extra} {
		for _, encoded := range set {
			raw, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				return nil, errors.New("this program was built with a key for the Index that is not a key")
			}
			trusted = append(trusted, ed25519.PublicKey(raw))
		}
	}
	return trusted, nil
}
