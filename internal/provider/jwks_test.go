package provider

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidc"
	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

// ed448Entry is an Ed448 key, as authentik publishes for an Ed448 signing key.
// go-jose does not support Ed448.
func ed448Entry() json.RawMessage {
	x := base64.RawURLEncoding.EncodeToString(make([]byte, 57))
	return json.RawMessage(`{"kty":"OKP","crv":"Ed448","kid":"ed448-key","use":"sig","x":"` + x + `"}`)
}

// rsa16384Entry is an RSA key above the plugin's 8192-bit modulus limit.
func rsa16384Entry() json.RawMessage {
	modulus := make([]byte, 2048)
	modulus[0], modulus[len(modulus)-1] = 0x80, 1
	n := base64.RawURLEncoding.EncodeToString(modulus)
	return json.RawMessage(`{"kty":"RSA","kid":"rsa-16384","use":"sig","n":"` + n + `","e":"AQAB"}`)
}

func TestGoogleCheckDoesNotRedeemWithExpiredKeys(t *testing.T) {
	idp := googleIdP(t)
	idp.Set(func(idp *oidctest.IdP) {
		idp.JWKSHeaders = http.Header{"Cache-Control": {"public, max-age=30"}, "Age": {"30"}}
	})
	p := newGoogleProvider(t, idp, baseSettings(idp))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	idp.Set(func(idp *oidctest.IdP) { idp.JWKSStatus = http.StatusServiceUnavailable })
	before := tokenCount(idp)
	resp := checkAccount(t, p, account)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
	if tokenCount(idp) != before || storedRefreshToken(resp.GetAccount()) != storedRefreshToken(account) {
		t.Error("a key outage should leave the Google grant untouched")
	}
	idp.Set(func(idp *oidctest.IdP) { idp.JWKSStatus = 0 })
	requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
}

func TestSignedUserinfoSharesKeysOnlyWithinSignIn(t *testing.T) {
	for _, directive := range []string{"no-cache", "no-store"} {
		t.Run(directive, func(t *testing.T) {
			idp := newIdP(t)
			idp.Set(func(idp *oidctest.IdP) {
				idp.SignedUserinfo = true
				idp.JWKSHeaders = http.Header{"Cache-Control": {directive}}
				// The keys become unavailable after the ID token checks out.
				idp.MutateUserinfo = func(map[string]any) { idp.JWKSStatus = http.StatusServiceUnavailable }
			})
			p := newProvider(t, baseSettings(idp))
			requireAccount(t, signIn(t, p, idp, "alice").account)
			requireDenial(t, signIn(t, p, idp, "bob").account, pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE, "jwks")
			if keys, info := idp.Counts(); keys != 2 || info != 1 {
				t.Errorf("JWKS fetched %d times, UserInfo %d times, want 2 and 1", keys, info)
			}
		})
	}
}

func TestSignedUserinfoRotatesKeyDuringSignIn(t *testing.T) {
	idp := newIdP(t)
	userinfo := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		idp.RotateKey(jose.ES256)
		w.Header().Set("Content-Type", "application/jwt")
		_, _ = w.Write([]byte(idp.Sign(map[string]any{"iss": idp.Issuer, "aud": idp.ClientID, "sub": "alice-sub"})))
	}))
	t.Cleanup(userinfo.Close)
	idp.Set(func(idp *oidctest.IdP) {
		idp.JWKSHeaders = http.Header{"Cache-Control": {"no-store"}}
		idp.MutateDiscovery = func(doc map[string]any) { doc["userinfo_endpoint"] = userinfo.URL }
	})
	p := newProvider(t, baseSettings(idp))
	requireAccount(t, signIn(t, p, idp, "alice").account)
	if hits, _ := idp.Counts(); hits != 2 {
		t.Errorf("JWKS fetched %d times, want 2 after rotation", hits)
	}
}

func TestHS256SignInAndCheckWithSignedUserinfoNeedNoJWKS(t *testing.T) {
	idp := newIdP(t)
	idp.Set(func(idp *oidctest.IdP) {
		idp.HS256, idp.SignedUserinfo = true, true
		idp.JWKSStatus = http.StatusServiceUnavailable
	})
	cfg := withLifetime(baseSettings(idp), "30d")
	cfg.connection["allow_hs256"] = true
	p := newProvider(t, cfg)
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	recheck(t, p, account, statusActive)
	idp.Revoke()
	recheck(t, p, account, statusNotPermitted)
	if hits, _ := idp.Counts(); hits != 0 {
		t.Errorf("JWKS fetched %d times for HS256, want 0", hits)
	}
}

func TestCheckPreloadsJWKSUnlessHS256AloneIsEnabled(t *testing.T) {
	idp := newIdP(t)
	idp.Set(func(i *oidctest.IdP) { i.HS256 = true })
	cfg := baseSettings(idp)
	cfg.connection["allow_hs256"] = true
	account := signIn(t, newProvider(t, cfg), idp, "alice").account
	requireAccount(t, account)
	for _, tc := range []struct {
		name  string
		algs  []string
		allow bool
	}{
		{"no opt-in", []string{"HS256"}, false},
		{"mixed", []string{"HS256", "RS256"}, true},
		{"unknown", []string{"unknown"}, true},
		{"empty", []string{}, true},
		{"missing", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp.Set(func(i *oidctest.IdP) {
				i.JWKSStatus = http.StatusServiceUnavailable
				i.MutateDiscovery = func(doc map[string]any) {
					if tc.algs == nil {
						delete(doc, "id_token_signing_alg_values_supported")
					} else {
						doc["id_token_signing_alg_values_supported"] = tc.algs
					}
				}
			})
			cfg.connection["allow_hs256"] = tc.allow
			before, _ := idp.Counts()
			grants := tokenCount(idp)
			requireStatus(t, checkAccount(t, newProvider(t, cfg), account), statusUnavailable)
			if after, _ := idp.Counts(); after != before+1 || tokenCount(idp) != grants {
				t.Error("check must load keys before redeeming the refresh token")
			}
		})
	}
}

// Discovery guides preloading. The actual signature still decides which
// key must verify the refreshed token.
func TestHS256DiscoveryStillVerifiesRefreshedTokens(t *testing.T) {
	idp := newIdP(t)
	idp.Set(func(i *oidctest.IdP) { i.HS256 = true })
	cfg := baseSettings(idp)
	cfg.connection["allow_hs256"] = true
	p := newProvider(t, cfg)
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	idp.Set(func(i *oidctest.IdP) { i.SignWithForeignKey = true })
	recheck(t, p, account, statusUnavailable)
	if hits, _ := idp.Counts(); hits != 0 {
		t.Errorf("JWKS fetched %d times for a wrong HS256 signature", hits)
	}
	idp.Set(func(i *oidctest.IdP) { i.HS256 = false })
	recheck(t, p, account, statusUnavailable)
	if hits, _ := idp.Counts(); hits != 1 {
		t.Errorf("JWKS fetched %d times for an unexpected RSA signature, want 1", hits)
	}
	idp.Set(func(i *oidctest.IdP) { i.SignWithForeignKey = false })
	recheck(t, p, account, statusActive)
}

func TestSignInSkipsJWKSEntriesThePluginCannotUse(t *testing.T) {
	for name, entry := range map[string]json.RawMessage{
		"Ed448":     ed448Entry(),
		"RSA 16384": rsa16384Entry(),
	} {
		t.Run(name, func(t *testing.T) {
			idp := newIdP(t)
			idp.Set(func(idp *oidctest.IdP) { idp.ExtraJWKS = []json.RawMessage{entry} })
			p := newProvider(t, baseSettings(idp))
			requireAccount(t, signIn(t, p, idp, "alice").account)
		})
	}
}

func TestTokenFromSkippedKeyNamesTheKey(t *testing.T) {
	idp := newIdP(t)
	idp.Set(func(idp *oidctest.IdP) { idp.ExtraJWKS = []json.RawMessage{ed448Entry()} })
	p := newProvider(t, baseSettings(idp))
	client, _, err := p.clientForTest()
	if err != nil {
		t.Fatal(err)
	}
	// An Ed25519 signature under the Ed448 entry's kid stands in for a token
	// the provider signed with that key.
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: jose.JSONWebKey{Key: private, KeyID: "ed448-key"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	payload, err := json.Marshal(map[string]any{
		"iss": idp.Issuer, "sub": "alice-sub", "aud": idp.ClientID,
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	object, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	token, err := object.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	// The provider's setup, not the token, is at fault, so it is a
	// configuration error: sign-in reports the provider as unavailable.
	_, err = client.VerifyIDToken(context.Background(), token, oidc.Expectations{})
	if !errors.Is(err, oidc.ErrConfig) || !strings.Contains(err.Error(), `kid "ed448-key" (OKP Ed448), a key the plugin cannot use`) {
		t.Fatalf("err = %v, want a configuration error naming the skipped key", err)
	}

	// A provider with one key may leave kid out of its tokens.
	signer, err = jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: private}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if object, err = signer.Sign(payload); err != nil {
		t.Fatal(err)
	}
	if token, err = object.CompactSerialize(); err != nil {
		t.Fatal(err)
	}
	_, err = client.VerifyIDToken(context.Background(), token, oidc.Expectations{})
	if !errors.Is(err, oidc.ErrConfig) || !strings.Contains(err.Error(), `kid "ed448-key" (OKP Ed448)`) {
		t.Fatalf("token without kid: err = %v, want a configuration error naming the skipped key", err)
	}
}

func TestTestConnectionNamesSkippedKeys(t *testing.T) {
	idp := newIdP(t)
	idp.Set(func(idp *oidctest.IdP) { idp.ExtraJWKS = []json.RawMessage{ed448Entry(), rsa16384Entry()} })
	resp := runTest(t, New(nil), baseSettings(idp))
	if !resp.GetOk() {
		t.Fatalf("connection test failed: %+v", resp.GetSteps())
	}
	message := stepsByID(resp)[stepJWKS].GetMessage()
	for _, want := range []string{"1 signing key(s)", "Skipped 2 key(s) the plugin cannot use", `kid "ed448-key" (OKP Ed448)`, `kid "rsa-16384" (RSA)`, "sign-in fails"} {
		if !strings.Contains(message, want) {
			t.Errorf("jwks message = %q, want it to contain %q", message, want)
		}
	}

	// With only keys it cannot use, the step fails and still names them.
	idp.Set(func(idp *oidctest.IdP) { idp.HideSigningKeys = true })
	resp = runTest(t, New(nil), baseSettings(idp))
	step := stepsByID(resp)[stepJWKS]
	if resp.GetOk() || step.GetOk() || !strings.Contains(step.GetMessage(), "no public signing keys the plugin can use") || !strings.Contains(step.GetMessage(), `kid "ed448-key" (OKP Ed448)`) {
		t.Fatalf("jwks step = %v %q, want a failure naming the skipped keys", step.GetOk(), step.GetMessage())
	}
}

// A provider that advertises EdDSA but publishes an Ed448 key the plugin
// skips, beside an RSA key, fails every sign-in, so the test must fail too,
// whether or not the RSA key names its alg.
func TestTestConnectionNeedsAKeyForTheAdvertisedAlgorithm(t *testing.T) {
	for _, omitAlg := range []bool{false, true} {
		idp := newIdP(t)
		idp.Set(func(idp *oidctest.IdP) {
			idp.ExtraJWKS = []json.RawMessage{ed448Entry()}
			idp.OmitKeyAlg = omitAlg
			idp.MutateDiscovery = func(doc map[string]any) { doc["id_token_signing_alg_values_supported"] = []string{"EdDSA"} }
		})
		resp := runTest(t, New(nil), baseSettings(idp))
		step := stepsByID(resp)[stepJWKS]
		if resp.GetOk() || step.GetOk() || !strings.Contains(step.GetMessage(), "none of its signing keys the plugin can use is for that") ||
			!strings.Contains(step.GetMessage(), `kid "ed448-key" (OKP Ed448)`) {
			t.Fatalf("RSA key without alg = %v: jwks step = %v %q, want a failure naming the skipped Ed448 key", omitAlg, step.GetOk(), step.GetMessage())
		}
	}
}

// Keys published without alg, as Entra ID does, still sign people in.
func TestSignInWithKeysWithoutAlg(t *testing.T) {
	for _, alg := range []jose.SignatureAlgorithm{jose.RS256, jose.ES384, jose.EdDSA} {
		idp := newIdP(t, oidctest.WithAlgorithm(alg))
		idp.Set(func(idp *oidctest.IdP) { idp.OmitKeyAlg = true })
		p := newProvider(t, baseSettings(idp))
		requireAccount(t, signIn(t, p, idp, "alice").account)
	}
}

// Each check loads its own keys before spending the refresh token.
func TestUncacheableKeysLoadOncePerCheck(t *testing.T) {
	for _, directive := range []string{"no-cache", "no-store"} {
		for _, signed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, signed userinfo %t", directive, signed), func(t *testing.T) {
				idp := newIdP(t)
				idp.Set(func(idp *oidctest.IdP) {
					idp.RotateRefreshTokens, idp.SignedUserinfo = true, signed
					idp.JWKSHeaders = http.Header{"Cache-Control": {directive}}
				})
				p := newProvider(t, groupsSettings(idp))
				account := signIn(t, p, idp, "alice").account
				requireAccount(t, account)
				for range 2 {
					before, _ := idp.Counts()
					recheck(t, p, account, statusActive)
					if after, _ := idp.Counts(); after-before != 1 {
						t.Errorf("a check fetched the signing keys %d times, want 1", after-before)
					}
				}

				leaveGroups(idp, "alice")
				idp.Set(func(idp *oidctest.IdP) {
					// The keys fail once the refresh token is spent.
					idp.MutateTokenResponse = func(map[string]any) { idp.JWKSStatus = http.StatusServiceUnavailable }
				})
				recheck(t, p, account, statusNotPermitted)
			})
		}
	}
}
