package main

import (
	"crypto/ed25519"

	"blackmere.dev/skim/indexkeys"
)

var testIndexKey string

func trustedKeys() ([]ed25519.PublicKey, error) {
	if testIndexKey != "" {
		return indexkeys.Trusted(testIndexKey)
	}
	return indexkeys.Trusted()
}
