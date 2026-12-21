package api

import (
	"crypto/rand"
	"encoding/hex"
)

// Runtime-generated throwaway credentials for harness-only API tests. They guard
// no real account: services are mocked or requests are rejected before anything
// is persisted. Generated once per process so request fixtures and mock
// expectations share a single value without drift, and no credential-shaped
// literal is checked into source (secret-handling review rule). The 32-hex-char
// values satisfy every DTO's Min(8) password rule — the only password
// constraint in the schemas.
var (
	fixturePassword      = randomTestCredential()
	wrongFixturePassword = randomTestCredential()
)

func randomTestCredential() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("api: test credential generation failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}
