package provider

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	jose "github.com/go-jose/go-jose/v4"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidc"
	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

// TestMLDSAPaths covers what an ML-DSA provider reaches beyond sign-in: a
// signed userinfo answer, the stored ID token a re-check reads, and the
// connection test. ML-DSA-87 has the largest keys and signatures.
func TestMLDSAPaths(t *testing.T) {
	idp := newIdP(t, oidctest.WithAlgorithm(jose.MLDSA87))
	idp.Set(func(idp *oidctest.IdP) { idp.SignedUserinfo, idp.OmitIDTokenOnRefresh = true, true })
	p := newProvider(t, baseSettings(idp))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)

	stored := account.GetRefreshState().GetFields()[refreshIDToken].GetStringValue()
	claims, err := oidc.UnverifiedClaims(stored)
	if err != nil || claims["sub"] != "alice-sub" {
		t.Fatalf("stored ML-DSA ID token: claims = %v, err = %v", claims, err)
	}
	requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)

	resp := runTest(t, New(nil), baseSettings(idp))
	if !resp.GetOk() {
		t.Fatalf("connection test failed: %+v", resp.GetSteps())
	}
	if message := stepsByID(resp)[stepJWKS].GetMessage(); !strings.Contains(message, "ID token algorithms: ML-DSA-87") {
		t.Errorf("jwks message = %q, want ML-DSA-87 listed", message)
	}
}

// TestMLDSAParameterSetIsBoundToTheKey checks that a token signed by an
// ML-DSA-65 key but labelled ML-DSA-44 is refused even though its signature is
// valid for the bytes it carries, so the header cannot choose how its
// signature is checked.
func TestMLDSAParameterSetIsBoundToTheKey(t *testing.T) {
	private, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	published, err := json.Marshal(jose.JSONWebKey{Key: private.PublicKey(), KeyID: "pq", Use: "sig"})
	if err != nil {
		t.Fatal(err)
	}
	idp := newIdP(t)
	idp.Set(func(idp *oidctest.IdP) { idp.ExtraJWKS = []json.RawMessage{published} })
	p := newProvider(t, baseSettings(idp))
	client, _, err := p.clientForTest()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims, err := json.Marshal(map[string]any{
		"iss": idp.Issuer, "sub": "alice-sub", "aud": idp.ClientID,
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(alg string) string {
		input := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"`+alg+`","kid":"pq"}`)) + "." +
			base64.RawURLEncoding.EncodeToString(claims)
		signature, err := private.Sign(nil, []byte(input), nil)
		if err != nil {
			t.Fatal(err)
		}
		return input + "." + base64.RawURLEncoding.EncodeToString(signature)
	}
	if _, err := client.VerifyIDToken(context.Background(), sign("ML-DSA-65"), oidc.Expectations{}); err != nil {
		t.Fatalf("control token rejected: %v", err)
	}
	_, err = client.VerifyIDToken(context.Background(), sign("ML-DSA-44"), oidc.Expectations{})
	if !errors.Is(err, oidc.ErrInvalidToken) || !strings.Contains(err.Error(), `no provider key matches kid "pq" and alg ML-DSA-44`) {
		t.Fatalf("relabeled token: err = %v, want it refused for the key's parameter set", err)
	}
}

// TestUnsupportedAlgorithmNamesWhatIsAccepted checks the refusal for an
// algorithm the plugin does not know: it lists only what the settings accept.
func TestUnsupportedAlgorithmNamesWhatIsAccepted(t *testing.T) {
	idp := newIdP(t)
	p := newProvider(t, baseSettings(idp))
	client, _, err := p.clientForTest()
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS512"}`)) + ".e30.c2ln"
	_, err = client.VerifyIDToken(context.Background(), token, oidc.Expectations{})
	if !errors.Is(err, oidc.ErrInvalidToken) || !strings.Contains(err.Error(), `signed with "HS512", which the plugin does not support; it accepts RS256`) {
		t.Fatalf("err = %v, want a refusal naming HS512 and the accepted algorithms", err)
	}
	if strings.Contains(err.Error(), "HS256") {
		t.Errorf("err = %v lists HS256, which is off", err)
	}

	// An encrypted token has five parts; its alg is a key-management one.
	jwe := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RSA-OAEP","enc":"A256GCM"}`)) + ".a.b.c.d"
	_, err = client.VerifyIDToken(context.Background(), jwe, oidc.Expectations{})
	if !errors.Is(err, oidc.ErrInvalidToken) || !strings.Contains(err.Error(), "encrypted (JWE)") {
		t.Fatalf("encrypted token: err = %v, want a refusal saying it is encrypted", err)
	}
}
