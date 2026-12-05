package oidc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

func rsaEntry(kid string, bits int) json.RawMessage {
	modulus := make([]byte, bits/8)
	modulus[0], modulus[len(modulus)-1] = 0x80, 1
	n := base64.RawURLEncoding.EncodeToString(modulus)
	return json.RawMessage(`{"kty":"RSA","kid":"` + kid + `","use":"sig","n":"` + n + `","e":"AQAB"}`)
}

func TestKeySetParse(t *testing.T) {
	x := base64.RawURLEncoding.EncodeToString(make([]byte, 57))
	set := rawKeySet{Keys: []json.RawMessage{
		rsaEntry("rsa-8192", 8192),   // within the plugin's limit: kept
		rsaEntry("rsa-16384", 16384), // above it: skipped
		json.RawMessage(`{"kid":"no-type","use":"sig"}`),
		// An encryption key the client cannot parse is dropped silently.
		json.RawMessage(`{"kty":"OKP","crv":"X448","kid":"enc-key","use":"enc","x":"` + x + `"}`),
	}}.parse()

	if len(set.Keys) != 1 || set.Keys[0].KeyID != "rsa-8192" {
		t.Fatalf("keys = %v, want only rsa-8192", set.Keys)
	}
	got := set.DescribeSkipped()
	want := `2 key(s) the plugin cannot use: kid "rsa-16384" (RSA), kid "no-type" (no kty)`
	if got != want {
		t.Fatalf("skipped = %q, want %q", got, want)
	}
	if _, ok := set.skipped("rsa-16384", "RS256"); !ok {
		t.Error("skipped(rsa-16384) not found")
	}
	if _, ok := set.skipped("rsa-8192", "RS256"); ok {
		t.Error("skipped(rsa-8192) reported a key the client parsed")
	}
	if _, ok := set.skipped("", "RS256"); ok {
		t.Error("skipped(\"\") matched a key")
	}
	if strings.Contains(got, "enc-key") {
		t.Error("an encryption key was reported")
	}

	// A parsed encryption key under the same kid as a skipped signing key
	// can't verify the token, so the skipped key is still the one named.
	shared := rawKeySet{Keys: []json.RawMessage{
		json.RawMessage(`{"kty":"OKP","crv":"Ed448","kid":"k1","use":"sig","x":"` + x + `"}`),
		json.RawMessage(strings.Replace(string(rsaEntry("k1", 2048)), `"use":"sig"`, `"use":"enc"`, 1)),
	}}.parse()
	if skipped, ok := shared.skipped("k1", "EdDSA"); !ok || skipped.Type != "OKP Ed448" {
		t.Errorf("skipped(k1) = %v, %v; want the Ed448 entry", skipped, ok)
	}

	// An RS256 signing key under the same kid can't verify an EdDSA token
	// either, so it doesn't hide the Ed448 entry; it does for RS256.
	rs := strings.Replace(string(rsaEntry("k1", 2048)), `"use":"sig"`, `"use":"sig","alg":"RS256"`, 1)
	both := rawKeySet{Keys: []json.RawMessage{
		json.RawMessage(`{"kty":"OKP","crv":"Ed448","kid":"k1","use":"sig","x":"` + x + `"}`),
		json.RawMessage(rs),
	}}.parse()
	if _, ok := both.skipped("k1", "EdDSA"); !ok {
		t.Error("skipped(k1, EdDSA) hidden by an RS256 key")
	}
	if _, ok := both.skipped("k1", "RS256"); ok {
		t.Error("skipped(k1, RS256) reported though the RS256 key can verify")
	}

	// A skipped entry that names another algorithm can't explain the token.
	named := rawKeySet{Keys: []json.RawMessage{
		json.RawMessage(`{"kty":"OKP","crv":"Ed448","kid":"k2","use":"sig","alg":"EdDSA","x":"` + x + `"}`),
	}}.parse()
	if _, ok := named.skipped("k2", "RS256"); ok {
		t.Error("skipped(k2, RS256) blamed an EdDSA entry")
	}
	if _, ok := named.skipped("k2", "EdDSA"); !ok {
		t.Error("skipped(k2, EdDSA) not found")
	}
}

func TestCanVerify(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		key  any
		yes  []string
		no   []string
	}{
		{"RSA", &rsaKey.PublicKey, []string{"RS256", "PS512"}, []string{"ES256", "EdDSA", "ML-DSA-65"}},
		{"EC P-384", &ecKey.PublicKey, []string{"ES384"}, []string{"ES256", "ES512", "RS256", "EdDSA"}},
		{"Ed25519", edPublic, []string{"EdDSA"}, []string{"RS256", "ES256"}},
	} {
		key := jose.JSONWebKey{Key: tt.key, Use: "sig"}
		for _, alg := range tt.yes {
			if !CanVerify(key, alg) {
				t.Errorf("%s without alg: CanVerify(%s) = false", tt.name, alg)
			}
		}
		for _, alg := range tt.no {
			if CanVerify(key, alg) {
				t.Errorf("%s without alg: CanVerify(%s) = true", tt.name, alg)
			}
		}
	}
	// A key that names its algorithm verifies only that one, and only when
	// its type fits: a P-384 key labelled ES256 can't verify ES256.
	named := jose.JSONWebKey{Key: &rsaKey.PublicKey, Use: "sig", Algorithm: "RS256"}
	if !CanVerify(named, "RS256") || CanVerify(named, "PS256") {
		t.Error("an RS256 key must verify RS256 only")
	}
	mislabelled := jose.JSONWebKey{Key: &ecKey.PublicKey, Use: "sig", Algorithm: "ES256"}
	if CanVerify(mislabelled, "ES256") {
		t.Error("a P-384 key labelled ES256 must not verify ES256")
	}
}
