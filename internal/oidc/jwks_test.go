package oidc

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

// inFakeTime runs fn with a client of idp in a synctest bubble, so the test can
// let the cached keys age with time.Sleep. The IdP is built outside the bubble:
// its server goroutines wait on the network, which would keep fake time still.
// For the same reason the client keeps no connection open between requests.
func inFakeTime(t *testing.T, idp *oidctest.IdP, fn func(t *testing.T, client *Client)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		client, err := NewClient(Settings{
			Issuer: idp.Issuer, ClientID: idp.ClientID, ClientSecret: idp.ClientSecret, CAPEM: idp.CAPEM(),
		})
		if err != nil {
			t.Fatal(err)
		}
		client.http.Transport.(*http.Transport).DisableKeepAlives = true
		fn(t, client)
	})
}

func testIDToken(idp *oidctest.IdP, lifetime time.Duration) string {
	now := time.Now()
	return idp.Sign(map[string]any{
		"iss": idp.Issuer, "sub": "alice-sub", "aud": idp.ClientID,
		"exp": now.Add(lifetime).Unix(), "iat": now.Unix(),
	})
}

func TestRetiredSigningKeyStopsVerifyingOnceKeysExpire(t *testing.T) {
	idp := oidctest.New(t)
	inFakeTime(t, idp, func(t *testing.T, client *Client) {
		ctx := context.Background()
		// Long-lived, so only the key decides whether it verifies later.
		oldToken := testIDToken(idp, 3*discoveryTTL)
		if _, err := client.VerifyIDToken(ctx, oldToken, Expectations{}); err != nil {
			t.Fatalf("token under the published key rejected: %v", err)
		}

		// The provider retires the key. Until the cached set expires, a
		// token under it still verifies, without another fetch.
		idp.RotateKey(jose.RS256)
		time.Sleep(discoveryTTL - time.Minute)
		if _, err := client.VerifyIDToken(ctx, oldToken, Expectations{}); err != nil {
			t.Fatalf("token under the cached key rejected before expiry: %v", err)
		}
		if jwks, _ := idp.Counts(); jwks != 1 {
			t.Fatalf("JWKS fetched %d times before expiry, want 1", jwks)
		}

		time.Sleep(time.Minute)
		_, err := client.VerifyIDToken(ctx, oldToken, Expectations{})
		if !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("token under the retired key after expiry: err = %v, want ErrInvalidToken", err)
		}
		// One refetch on expiry, then the forced refetch for the unknown kid.
		if jwks, _ := idp.Counts(); jwks != 3 {
			t.Fatalf("JWKS fetched %d times after expiry, want 3", jwks)
		}
		if _, err := client.VerifyIDToken(ctx, testIDToken(idp, 5*time.Minute), Expectations{}); err != nil {
			t.Fatalf("token under the new key rejected: %v", err)
		}
	})
}

func TestKeysExpireWithTheDiscoveryThatNamedThem(t *testing.T) {
	idp := oidctest.New(t)
	inFakeTime(t, idp, func(t *testing.T, client *Client) {
		ctx := context.Background()
		if _, err := client.VerifyIDToken(ctx, testIDToken(idp, 5*time.Minute), Expectations{}); err != nil {
			t.Fatalf("token rejected: %v", err)
		}

		// Shortly before discovery expires, a new key forces a key refetch
		// through the cached discovery document.
		time.Sleep(discoveryTTL - time.Minute)
		idp.RotateKey(jose.RS256)
		newToken := testIDToken(idp, 3*discoveryTTL)
		if _, err := client.VerifyIDToken(ctx, newToken, Expectations{}); err != nil {
			t.Fatalf("token under the new key rejected: %v", err)
		}

		// The provider retires that key too. Once the discovery document
		// expires, the keys fetched through it expire with it.
		idp.RotateKey(jose.RS256)
		time.Sleep(time.Minute + time.Second)
		if _, err := client.VerifyIDToken(ctx, newToken, Expectations{}); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("token under a retired key after discovery expired: err = %v, want ErrInvalidToken", err)
		}
	})
}

func TestRefetchAfterPreparePicksUpANewKey(t *testing.T) {
	idp := oidctest.New(t)
	inFakeTime(t, idp, func(t *testing.T, client *Client) {
		ctx := context.Background()
		if _, err := client.VerifyIDToken(ctx, testIDToken(idp, 5*time.Minute), Expectations{}); err != nil {
			t.Fatalf("token rejected: %v", err)
		}

		// An account check warms the expired keys, then the provider
		// rotates before the refreshed token arrives. The forced refetch
		// for its new kid must still run.
		time.Sleep(discoveryTTL)
		keys, err := client.Prepare(ctx)
		if err != nil {
			t.Fatal(err)
		}
		idp.RotateKey(jose.RS256)
		if _, err := client.VerifyIDToken(ctx, testIDToken(idp, 5*time.Minute), Expectations{Keys: keys}); err != nil {
			t.Fatalf("token under a key published after Prepare rejected: %v", err)
		}
	})
}

func TestExpiredKeysAreNotUsedWhenRefetchFails(t *testing.T) {
	idp := oidctest.New(t)
	inFakeTime(t, idp, func(t *testing.T, client *Client) {
		ctx := context.Background()
		token := testIDToken(idp, 3*discoveryTTL)
		if _, err := client.VerifyIDToken(ctx, token, Expectations{}); err != nil {
			t.Fatalf("token rejected: %v", err)
		}

		time.Sleep(discoveryTTL)
		idp.Set(func(idp *oidctest.IdP) { idp.JWKSStatus = http.StatusServiceUnavailable })
		if _, err := client.VerifyIDToken(ctx, token, Expectations{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expired keys with the JWKS endpoint failing: err = %v, want ErrUnavailable", err)
		}

		// Once the provider answers again, verification recovers.
		idp.Set(func(idp *oidctest.IdP) { idp.JWKSStatus = 0 })
		if _, err := client.VerifyIDToken(ctx, token, Expectations{}); err != nil {
			t.Fatalf("token rejected after the provider recovered: %v", err)
		}
	})
}
