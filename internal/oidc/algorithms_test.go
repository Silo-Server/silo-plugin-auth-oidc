package oidc

import (
	"context"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

// TestEveryAlgorithmVerifies signs a token with each algorithm the client
// knows and verifies it, with the provider's keys published with and without
// alg, so a row added to the algorithm table fails here until
// internal/oidctest can sign with it and keyTypeFits knows its key type.
func TestEveryAlgorithmVerifies(t *testing.T) {
	for _, algorithm := range signatureAlgorithms {
		for _, omitAlg := range []bool{false, true} {
			if omitAlg && algorithm.key != fromJWKS {
				continue
			}
			name := string(algorithm.name)
			if omitAlg {
				name += " without alg"
			}
			t.Run(name, func(t *testing.T) { verifyWith(t, algorithm, omitAlg) })
		}
	}
}

func verifyWith(t *testing.T, algorithm signatureAlgorithm, omitAlg bool) {
	alg := algorithm.name
	var idp *oidctest.IdP
	allowHS256 := algorithm.key == fromClientSecret
	switch {
	case alg == jose.HS256:
		idp = oidctest.New(t)
		idp.Set(func(idp *oidctest.IdP) { idp.HS256 = true })
	case allowHS256:
		t.Fatalf("teach internal/oidctest to sign with the client secret using %s", alg)
	default:
		idp = oidctest.New(t, oidctest.WithAlgorithm(alg))
		idp.Set(func(idp *oidctest.IdP) { idp.OmitKeyAlg = omitAlg })
	}
	client, err := NewClient(Settings{
		Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret,
		CAPEM: idp.CAPEM(), AllowHS256: allowHS256,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token := idp.Sign(map[string]any{
		"iss": idp.Issuer, "sub": "alice-sub", "aud": idp.ClientID,
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
	})
	if _, err := client.VerifyIDToken(context.Background(), token, Expectations{}); err != nil {
		t.Fatalf("verify %s: %v", alg, err)
	}
	if !client.AcceptsAlgorithm(string(alg)) {
		t.Errorf("AcceptsAlgorithm(%s) = false", alg)
	}
}
