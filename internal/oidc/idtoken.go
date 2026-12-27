package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Expectations are the per-token checks on top of issuer, audience and time.
type Expectations struct {
	// Nonce must match the nonce claim when CheckNonce is set.
	Nonce      string
	CheckNonce bool
	// Subject, set on refresh, must match sub. A nonce the refreshed token
	// carries must then match Nonce too; it may also carry none.
	//
	// auth_time and further audiences are not compared. Keycloak moves
	// auth_time when the person logs in again for any other application, and
	// builds aud from its current mappers.
	Subject string
	// Keys, when set, are the signing keys Prepare returned for this check.
	// The client loads others only when none of them fits the token.
	Keys *KeySet
}

// VerifyIDToken checks the signature, iss, aud/azp, exp, iat, nbf, sub and,
// when asked, nonce. It returns the token's claims.
func (c *Client) VerifyIDToken(ctx context.Context, raw string, expect Expectations) (map[string]any, error) {
	claims, _, err := c.VerifyIDTokenAndKeys(ctx, raw, expect)
	return claims, err
}

// VerifyIDTokenAndKeys also returns the keys used for verification so a
// signed UserInfo response in this same sign-in or check can use them.
// HS256 leaves the supplied keys unchanged and needs no JWKS request.
func (c *Client) VerifyIDTokenAndKeys(ctx context.Context, raw string, expect Expectations) (map[string]any, *KeySet, error) {
	if raw == "" {
		return nil, nil, fmt.Errorf("%w: the token response has no id_token", ErrInvalidToken)
	}
	payload, keys, err := c.verifySignature(ctx, raw, expect.Keys)
	if err != nil {
		return nil, nil, err
	}
	claims, err := decodeClaims(payload)
	if err != nil {
		return nil, nil, err
	}
	if err := c.checkClaims(claims, expect); err != nil {
		return nil, nil, err
	}
	return claims, keys, nil
}

// UnverifiedClaims decodes a JWT payload without checking its signature. Use
// it only for tokens this client verified earlier and stored.
func UnverifiedClaims(raw string) (map[string]any, error) {
	jws, err := jose.ParseSignedCompact(raw, knownAlgorithms)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	return decodeClaims(jws.UnsafePayloadWithoutVerification())
}

func (c *Client) verifySignedUserInfo(ctx context.Context, raw string, keys *KeySet) (map[string]any, error) {
	payload, _, err := c.verifySignature(ctx, raw, keys)
	if err != nil {
		return nil, err
	}
	claims, err := decodeClaims(payload)
	if err != nil {
		return nil, err
	}
	if iss, ok := claims["iss"]; ok && iss != c.settings.Issuer {
		return nil, fmt.Errorf("%w: signed userinfo iss does not match the issuer", ErrInvalidToken)
	}
	if _, ok := claims["aud"]; ok && !audienceContains(claims["aud"], c.settings.ClientID) {
		return nil, fmt.Errorf("%w: signed userinfo aud does not include the client ID", ErrInvalidToken)
	}
	return claims, nil
}

// verifySignature tries the supplied keys first and returns the set that
// verified the token, which may have changed during a key rotation.
func (c *Client) verifySignature(ctx context.Context, raw string, keys *KeySet) ([]byte, *KeySet, error) {
	if strings.Count(raw, ".") == 4 {
		return nil, nil, fmt.Errorf("%w: the token is encrypted (JWE), which the plugin does not support; turn off ID token and userinfo encryption at the provider", ErrInvalidToken)
	}
	jws, err := jose.ParseSignedCompact(raw, knownAlgorithms)
	var unexpected *jose.ErrUnexpectedSignatureAlgorithm
	switch {
	case errors.As(err, &unexpected):
		return nil, nil, fmt.Errorf("%w: the provider signed with %q, which the plugin does not support; it accepts %s",
			ErrInvalidToken, unexpected.Got, strings.Join(c.acceptedNames(), ", "))
	case err != nil:
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	header := jws.Signatures[0].Header
	algorithm, ok := lookupAlgorithm(header.Algorithm)
	if !ok {
		// Unreachable: parsing allowed only known algorithms.
		return nil, nil, fmt.Errorf("%w: unexpected signature algorithm %q", ErrInvalidToken, header.Algorithm)
	}
	// The settings decide before the client secret is used as a key.
	if algorithm.key == fromClientSecret && !c.accepts(algorithm) {
		return nil, nil, fmt.Errorf("%w: the provider signed with %s, which uses the client secret; configure a signing key at the provider, or turn on %s",
			ErrInvalidToken, algorithm.name, AllowHS256Setting)
	}
	if algorithm.key == fromClientSecret {
		payload, err := jws.Verify([]byte(c.settings.ClientSecret))
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %s signature: %v", ErrInvalidToken, algorithm.name, err)
		}
		return payload, keys, nil
	}

	alg := string(algorithm.name)
	set, candidates := keys, keys.candidates(header.KeyID, alg)
	if len(candidates) == 0 {
		if set, err = c.JWKS(ctx, false); err != nil {
			return nil, nil, err
		}
		candidates = set.candidates(header.KeyID, alg)
	}
	if len(candidates) == 0 && !set.noReuse {
		// Unknown kid, or no key for the algorithm: the provider may have
		// rotated its keys. Refetch once (rate limited) and retry.
		if set, err = c.JWKS(ctx, true); err != nil {
			return nil, nil, err
		}
		candidates = set.candidates(header.KeyID, alg)
	}
	if len(candidates) == 0 {
		// A key of a type the plugin cannot verify is the provider's setup,
		// not a bad token, so it is reported like an unusable JWKS: the key
		// the token names, or for a token without a kid, any such key.
		if skipped, ok := set.skipped(header.KeyID, alg); ok {
			return nil, nil, fmt.Errorf("%w: the provider signed with %s, a key the plugin cannot use", ErrConfig, skipped)
		}
		if header.KeyID == "" && len(set.Skipped) > 0 {
			return nil, nil, fmt.Errorf("%w: no provider key the plugin can use for alg %s; the JWKS has %s", ErrConfig, algorithm.name, set.DescribeSkipped())
		}
		return nil, nil, fmt.Errorf("%w: no provider key matches kid %q and alg %s", ErrInvalidToken, header.KeyID, algorithm.name)
	}
	var lastErr error
	for _, key := range candidates {
		payload, err := jws.Verify(key)
		if err == nil {
			return payload, set, nil
		}
		lastErr = err
	}
	return nil, nil, fmt.Errorf("%w: signature: %v", ErrInvalidToken, lastErr)
}

// candidates returns the keys that can verify alg, under kid when the token
// names one. A nil set has none.
func (s *KeySet) candidates(kid, alg string) []jose.JSONWebKey {
	if s == nil {
		return nil
	}
	var keys []jose.JSONWebKey
	for _, key := range s.Keys {
		if (kid != "" && key.KeyID != kid) || !CanVerify(key, alg) {
			continue
		}
		keys = append(keys, key)
	}
	return keys
}

// DescribeSkipped names the entries of a JWKS the client could not parse, or
// returns "" when there are none.
func (s *KeySet) DescribeSkipped() string {
	if len(s.Skipped) == 0 {
		return ""
	}
	names := make([]string, len(s.Skipped))
	for i, key := range s.Skipped {
		names[i] = key.String()
	}
	return fmt.Sprintf("%d key(s) the plugin cannot use: %s", len(s.Skipped), strings.Join(names, ", "))
}

// MatchIssuer reports whether an ID token's iss names the configured issuer:
// exactly, or, with schemeless, as the issuer without its https:// prefix.
// Google documents that its ID tokens carry "https://accounts.google.com or
// accounts.google.com".
func MatchIssuer(configured, iss string, schemeless bool) bool {
	if iss == configured {
		return true
	}
	return schemeless && iss == strings.TrimPrefix(configured, "https://")
}

// checkClaims validates the ID token claims. A schemeless iss accepted under
// SchemelessIssuer is replaced with the configured issuer, so the account key
// built from iss stays the exact issuer.
func (c *Client) checkClaims(claims map[string]any, expect Expectations) error {
	iss, _ := claims["iss"].(string)
	if !MatchIssuer(c.settings.Issuer, iss, c.settings.SchemelessIssuer) {
		return fmt.Errorf("%w: iss %q does not match the issuer", ErrOtherGrant, iss)
	}
	if err := checkClient(claims, c.settings.ClientID); err != nil {
		return err
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return fmt.Errorf("%w: sub is missing", ErrOtherGrant)
	}
	if expect.Subject != "" && sub != expect.Subject {
		return fmt.Errorf("%w: sub changed", ErrOtherGrant)
	}
	now := time.Now()
	exp, ok := numericDate(claims["exp"])
	if !ok {
		return fmt.Errorf("%w: exp is missing", ErrInvalidToken)
	}
	if !now.Before(exp.Add(clockSkew)) {
		return fmt.Errorf("%w: token expired at %s", ErrInvalidToken, exp.UTC().Format(time.RFC3339))
	}
	iat, ok := numericDate(claims["iat"])
	if !ok {
		return fmt.Errorf("%w: iat is missing", ErrInvalidToken)
	}
	if iat.After(now.Add(clockSkew)) {
		return fmt.Errorf("%w: iat is in the future", ErrInvalidToken)
	}
	if nbf, ok := numericDate(claims["nbf"]); ok && nbf.After(now.Add(clockSkew)) {
		return fmt.Errorf("%w: token not valid yet", ErrInvalidToken)
	}
	// A refresh may omit nonce. Any returned nonce must match the
	// original request, including after earlier refreshes (OIDC Core 12.2).
	if value, present := claims["nonce"]; expect.CheckNonce || (expect.Subject != "" && present) {
		nonce, ok := value.(string)
		if !ok || expect.Nonce == "" || subtle.ConstantTimeCompare([]byte(nonce), []byte(expect.Nonce)) != 1 {
			return fmt.Errorf("%w: nonce does not match", ErrOtherGrant)
		}
	}
	claims["iss"] = c.settings.Issuer
	return nil
}

// jwtExpiry reads the exp claim of a JWT without verifying it, or returns the
// zero time. It serves only as a lifetime hint for refresh tokens, which some
// providers (Keycloak) issue as JWTs; opaque tokens have no hint.
func jwtExpiry(raw string) time.Time {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp json.Number `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return time.Time{}
	}
	exp, err := claims.Exp.Float64()
	if err != nil || exp <= 0 {
		return time.Time{}
	}
	return time.Unix(int64(exp), 0)
}

func decodeClaims(payload []byte) (map[string]any, error) {
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("%w: claims are not a JSON object", ErrInvalidToken)
	}
	return claims, nil
}

// IssuedTo applies the same audience and authorized party checks to a
// previously verified ID token as to a new one.
func IssuedTo(claims map[string]any, clientID string) bool {
	return checkClient(claims, clientID) == nil
}

// LegacyClientID identifies the client of a grant saved before the plugin
// recorded it. An audience list alone cannot distinguish multiple clients.
// The caller must still validate the token for that client with IssuedTo.
func LegacyClientID(claims map[string]any) string {
	if azp, present := claims["azp"]; present {
		id, _ := azp.(string)
		return id
	}
	aud := audiences(claims["aud"])
	if len(aud) == 0 {
		return ""
	}
	for _, id := range aud[1:] {
		if id != aud[0] {
			return ""
		}
	}
	return aud[0]
}

func audienceContains(aud any, clientID string) bool {
	switch value := aud.(type) {
	case string:
		return value == clientID
	case []any:
		for _, entry := range value {
			if s, ok := entry.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

// checkClient requires aud to include the client ID, and azp, when the
// provider sends one, to be the client ID. Other audiences are accepted:
// Zitadel lists the project and its other clients, Oracle its issuer, and a
// Keycloak mapper any client. The plugin reads ID tokens only from answers to
// its own token requests, so one with more audiences is still its own.
func checkClient(claims map[string]any, clientID string) error {
	if !slices.Contains(audiences(claims["aud"]), clientID) {
		return fmt.Errorf("%w: aud does not include the client ID", ErrOtherGrant)
	}
	if azp, present := claims["azp"]; present && azp != clientID {
		return fmt.Errorf("%w: azp is not the client ID", ErrOtherGrant)
	}
	return nil
}

// audiences accepts a string or an array of strings. A malformed entry
// invalidates the whole claim, even if another entry matches this client.
func audiences(aud any) []string {
	switch value := aud.(type) {
	case string:
		if value != "" {
			return []string{value}
		}
	case []any:
		out := make([]string, len(value))
		for i, entry := range value {
			s, ok := entry.(string)
			if !ok || s == "" {
				return nil
			}
			out[i] = s
		}
		return out
	}
	return nil
}

func numericDate(value any) (time.Time, bool) {
	switch v := value.(type) {
	case float64:
		return time.Unix(int64(v), 0), true
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			return time.Time{}, false
		}
		return time.Unix(int64(f), 0), true
	}
	return time.Time{}, false
}

// RandomToken returns n random bytes, base64url encoded without padding.
func RandomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// S256Challenge computes the PKCE S256 code challenge for a verifier.
func S256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func basicAuth(user, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
}
