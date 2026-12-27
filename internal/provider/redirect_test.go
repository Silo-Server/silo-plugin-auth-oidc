package provider

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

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
