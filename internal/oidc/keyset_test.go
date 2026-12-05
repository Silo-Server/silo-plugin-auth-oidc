package oidc

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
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
	if _, ok := set.skipped("rsa-16384"); !ok {
		t.Error("skipped(rsa-16384) not found")
	}
	if _, ok := set.skipped("rsa-8192"); ok {
		t.Error("skipped(rsa-8192) reported a key the client parsed")
	}
	if _, ok := set.skipped(""); ok {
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
	if skipped, ok := shared.skipped("k1"); !ok || skipped.Type != "OKP Ed448" {
		t.Errorf("skipped(k1) = %v, %v; want the Ed448 entry", skipped, ok)
	}
}
