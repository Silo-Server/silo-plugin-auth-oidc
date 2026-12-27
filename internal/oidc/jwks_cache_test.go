package oidc

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

func TestJWKSLifetime(t *testing.T) {
	for _, tt := range []struct {
		name    string
		control []string
		age     string
		want    time.Duration
	}{
		{"no directive", nil, "", discoveryTTL},
		{"no max age", []string{"public, must-revalidate"}, "", discoveryTTL},
		{"shared cache only", []string{"s-maxage=10"}, "", discoveryTTL},
		{"max age", []string{"public, max-age=120, must-revalidate"}, "", 2 * time.Minute},
		{"quoted and aged", []string{"public", ` MAX-AGE = "120"`}, "20", 100 * time.Second},
		{"age applied before cap", []string{"max-age=5400"}, "3000", 40 * time.Minute},
		{"discovery cap", []string{"max-age=86400"}, "20", discoveryTTL},
		{"large", []string{"max-age=18446744073709551615"}, "", discoveryTTL},
		{"no cache", []string{"max-age=3600", "No-Cache"}, "", 0},
		{"no store", []string{"no-store, max-age=3600"}, "", 0},
		{"zero", []string{"max-age=0"}, "", 0},
		{"exhausted", []string{"max-age=30"}, "30", 0},
		{"stale", []string{"max-age=30"}, "31", 0},
		{"invalid age", []string{"max-age=30"}, "-1", 0},
		{"invalid max age", []string{"max-age=invalid"}, "", 0},
		{"conflicting", []string{"max-age=30", "max-age=60"}, "", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			headers := http.Header{"Cache-Control": tt.control}
			if tt.age != "" {
				headers.Set("Age", tt.age)
			}
			if got := jwksLifetime(headers); got != tt.want {
				t.Errorf("jwksLifetime = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestJWKSProviderExpiry(t *testing.T) {
	idp := oidctest.New(t)
	idp.Set(func(idp *oidctest.IdP) {
		idp.JWKSHeaders = http.Header{"Cache-Control": {"public, max-age=120"}, "Age": {"90"}}
	})
	inFakeTime(t, idp, func(t *testing.T, client *Client) {
		ctx := context.Background()
		token := testIDToken(idp, time.Hour)
		if _, err := client.VerifyIDToken(ctx, token, Expectations{}); err != nil {
			t.Fatal(err)
		}
		idp.Set(func(idp *oidctest.IdP) { idp.JWKSStatus = http.StatusServiceUnavailable })
		time.Sleep(29 * time.Second)
		if _, err := client.VerifyIDToken(ctx, token, Expectations{}); err != nil {
			t.Fatalf("cached key rejected before max-age minus Age: %v", err)
		}
		time.Sleep(time.Second)
		if _, err := client.VerifyIDToken(ctx, token, Expectations{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expired key during outage: err = %v, want ErrUnavailable", err)
		}
		idp.Set(func(idp *oidctest.IdP) { idp.JWKSStatus = 0 })
		idp.RotateKey(jose.RS256)
		if _, err := client.VerifyIDToken(ctx, token, Expectations{}); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("retired key after recovery: err = %v, want ErrInvalidToken", err)
		}
	})
}

func TestJWKSNoReuseAfterForcedRefetch(t *testing.T) {
	for _, directive := range []string{"no-store", "no-cache", "max-age=0"} {
		t.Run(directive, func(t *testing.T) {
			idp := oidctest.New(t)
			inFakeTime(t, idp, func(t *testing.T, client *Client) {
				ctx := context.Background()
				old := testIDToken(idp, time.Hour)
				if _, err := client.VerifyIDToken(ctx, old, Expectations{}); err != nil {
					t.Fatal(err)
				}
				idp.RotateKey(jose.RS256)
				idp.Set(func(idp *oidctest.IdP) {
					idp.JWKSHeaders = http.Header{"Cache-Control": {directive}}
				})
				if _, err := client.VerifyIDToken(ctx, testIDToken(idp, time.Hour), Expectations{}); err != nil {
					t.Fatalf("fresh response unusable: %v", err)
				}
				if client.keys != nil {
					t.Fatal("kept keys after a non-cacheable forced refetch")
				}
				if _, err := client.VerifyIDToken(ctx, old, Expectations{}); !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("retired key: err = %v, want ErrInvalidToken", err)
				}
				if n, _ := idp.Counts(); n != 3 {
					t.Fatalf("JWKS fetched %d times, want 3 (no extra retry for the retired key)", n)
				}
			})
		})
	}
}

// Prepared keys serve the check they were loaded for, whatever the provider
// says about caching. Only a key published after that needs another fetch.
func TestPreparedKeysServeTheirCheck(t *testing.T) {
	for _, directive := range []string{"no-store", "no-cache", "max-age=1"} {
		t.Run(directive, func(t *testing.T) {
			idp := oidctest.New(t)
			idp.Set(func(idp *oidctest.IdP) {
				idp.JWKSHeaders = http.Header{"Cache-Control": {directive}}
			})
			inFakeTime(t, idp, func(t *testing.T, client *Client) {
				ctx := context.Background()
				keys, err := client.Prepare(ctx)
				if err != nil {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Second)
				idp.Set(func(idp *oidctest.IdP) { idp.JWKSStatus = http.StatusServiceUnavailable })
				if _, err := client.VerifyIDToken(ctx, testIDToken(idp, time.Hour), Expectations{Keys: keys}); err != nil {
					t.Fatalf("token under a prepared key: %v", err)
				}
				if n, _ := idp.Counts(); n != 1 {
					t.Fatalf("JWKS fetched %d times, want 1", n)
				}

				idp.Set(func(idp *oidctest.IdP) { idp.JWKSStatus = 0 })
				idp.RotateKey(jose.RS256)
				if _, err := client.VerifyIDToken(ctx, testIDToken(idp, time.Hour), Expectations{Keys: keys}); err != nil {
					t.Fatalf("token under a key published after Prepare: %v", err)
				}
				if n, _ := idp.Counts(); n != 2 {
					t.Fatalf("JWKS fetched %d times, want 2", n)
				}
			})
		})
	}
}
