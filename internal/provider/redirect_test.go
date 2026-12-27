package provider

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

func TestConnectionRejectsRedirectOnFallbackCodeProbe(t *testing.T) {
	idp := newIdP(t)
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.FormValue("grant_type") {
		case "refresh_token":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported_grant_type"}`))
		case "authorization_code":
			http.Redirect(w, r, idp.Issuer+"/token", http.StatusTemporaryRedirect)
		default:
			t.Error("unexpected grant type")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(endpoint.Close)
	idp.Set(func(i *oidctest.IdP) {
		i.MutateDiscovery = func(doc map[string]any) { doc["token_endpoint"] = endpoint.URL }
	})
	cfg := baseSettings(idp)
	resp := runTest(t, New(nil), cfg)
	step := lastStep(resp)
	if resp.GetOk() || step.GetOk() || step.GetId() != stepClient || !strings.Contains(step.GetMessage(), "307") {
		t.Errorf("expected a failed client credentials step naming the redirect, got %s (%s)", step.GetId(), step.GetMessage())
	}
	if tokenCount(idp) != 0 {
		t.Error("the fallback probe followed a token endpoint redirect")
	}
}

func TestCredentialRequestsRefuseRedirects(t *testing.T) {
	idp := newIdP(t)
	cfg := baseSettings(idp)
	account := signIn(t, newProvider(t, cfg), idp, "alice").account
	requireAccount(t, account)

	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(target.Close)
	for _, tc := range []struct {
		endpoint, method string
		status           int
	}{
		{"token_endpoint", "client_secret_post", http.StatusTemporaryRedirect},
		{"token_endpoint", "client_secret_basic", http.StatusPermanentRedirect},
		{"userinfo_endpoint", "client_secret_basic", http.StatusFound},
	} {
		t.Run(tc.endpoint+"/"+tc.method, func(t *testing.T) {
			redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL, tc.status)
			}))
			t.Cleanup(redirect.Close)
			idp.Set(func(idp *oidctest.IdP) {
				idp.MutateDiscovery = func(doc map[string]any) { doc[tc.endpoint] = redirect.URL }
			})
			cfg.connection["token_endpoint_auth_method"] = tc.method
			p := newProvider(t, cfg)
			got := signIn(t, p, idp, "bob").account
			requireDenial(t, got, pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE, strconv.Itoa(tc.status))
			requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
			if tc.endpoint == "token_endpoint" && runTest(t, p, cfg).GetOk() {
				t.Error("connection test accepted a redirected token request")
			}
			if hits.Load() != 0 {
				t.Error("a credential-bearing request followed a redirect")
			}
		})
	}
}
