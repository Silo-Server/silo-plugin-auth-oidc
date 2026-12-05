package oidc

import (
	"slices"

	jose "github.com/go-jose/go-jose/v4"
)

// AllowHS256Setting names the connection setting that accepts ID tokens
// signed with the client secret, as admins find it in the plugin's settings.
const AllowHS256Setting = `"Allow HS256 ID tokens" under Advanced`

// keySource says which key verifies a signature algorithm.
type keySource int

const (
	// fromJWKS verifies with a public key the provider publishes in its JWKS.
	fromJWKS keySource = iota
	// fromClientSecret verifies with the client secret. Silo and the provider
	// share that secret, so these algorithms stay behind AllowHS256.
	fromClientSecret
)

// signatureAlgorithm is one JWS algorithm the client verifies ID tokens and
// signed userinfo with.
type signatureAlgorithm struct {
	name jose.SignatureAlgorithm
	key  keySource
}

// signatureAlgorithms is every algorithm the client knows. Parsing, the
// accepted list, key selection, the connection test, and refusal messages all
// read it. Another algorithm that go-jose verifies with a JWKS key is one row
// here; TestEveryAlgorithmVerifies then fails until internal/oidctest can make
// a key for it and keyTypeFits in client.go has a case for that key's type.
// A client-secret algorithm needs more; see the README.
var signatureAlgorithms = []signatureAlgorithm{
	{name: jose.RS256}, {name: jose.RS384}, {name: jose.RS512},
	{name: jose.PS256}, {name: jose.PS384}, {name: jose.PS512},
	{name: jose.ES256}, {name: jose.ES384}, {name: jose.ES512},
	{name: jose.EdDSA},
	// ML-DSA (FIPS 204), with the JOSE identifiers and AKP keys of RFC 9964.
	{name: jose.MLDSA44}, {name: jose.MLDSA65}, {name: jose.MLDSA87},
	{name: jose.HS256, key: fromClientSecret},
}

// knownAlgorithms lists every algorithm in signatureAlgorithms. Incoming
// tokens and stored ones are parsed against it; the settings then decide
// whether the token's algorithm is accepted before any key is used.
var knownAlgorithms = func() []jose.SignatureAlgorithm {
	names := make([]jose.SignatureAlgorithm, len(signatureAlgorithms))
	for i, algorithm := range signatureAlgorithms {
		names[i] = algorithm.name
	}
	return names
}()

func lookupAlgorithm(name string) (signatureAlgorithm, bool) {
	i := slices.IndexFunc(signatureAlgorithms, func(a signatureAlgorithm) bool { return string(a.name) == name })
	if i < 0 {
		return signatureAlgorithm{}, false
	}
	return signatureAlgorithms[i], true
}

// SignedWithClientSecret reports whether alg is an algorithm the client
// verifies with the client secret, accepted only behind AllowHS256.
func SignedWithClientSecret(alg string) bool {
	algorithm, ok := lookupAlgorithm(alg)
	return ok && algorithm.key == fromClientSecret
}

func (c *Client) accepts(algorithm signatureAlgorithm) bool {
	return algorithm.key == fromJWKS || c.settings.AllowHS256
}

// acceptedNames lists the algorithms the settings accept, for messages.
func (c *Client) acceptedNames() []string {
	var names []string
	for _, algorithm := range signatureAlgorithms {
		if c.accepts(algorithm) {
			names = append(names, string(algorithm.name))
		}
	}
	return names
}

// AcceptsAlgorithm reports whether ID tokens signed with alg are accepted.
func (c *Client) AcceptsAlgorithm(alg string) bool {
	algorithm, ok := lookupAlgorithm(alg)
	return ok && c.accepts(algorithm)
}
