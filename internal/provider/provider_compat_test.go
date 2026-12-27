package provider

import (
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

// The tests in this file pin what real providers send. A stricter check once
// refused these sign-ins, or left accounts that were never checked again: Silo
// then kept the sessions of people who had lost their access. So each test
// also takes the access away and expects the next check to notice.

const (
	statusActive       = pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE
	statusNotPermitted = pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED
)

// recheck runs one account check and keeps the state it returns, as Silo does.
func recheck(t *testing.T, p *Provider, account *pluginv1.AuthenticateResponse, want pluginv1.CheckAccountStatus) *pluginv1.CheckAccountResponse {
	t.Helper()
	resp := checkAccount(t, p, account)
	requireStatus(t, resp, want)
	if state := resp.GetAccount().GetRefreshState(); state != nil {
		account.RefreshState = state
	}
	return resp
}

// leaveGroups takes login out of every group at the provider.
func leaveGroups(idp *oidctest.IdP, login string) {
	idp.Set(func(idp *oidctest.IdP) { idp.Users[login].IDTokenClaims["groups"] = []any{} })
}

// Providers name more audiences than Silo's client: Zitadel every client of
// the project and the project itself, a Keycloak audience mapper any client,
// and Oracle its issuer, with an azp it documents as optional.
func TestProviderAddsAudiences(t *testing.T) {
	for _, tt := range []struct {
		name string
		aud  []any
		azp  string
	}{
		{"Zitadel project with another client", []any{"silo", "another-client", "290000000000000001"}, "silo"},
		{"Keycloak audience mapper", []any{"account", "silo"}, "silo"},
		{"Oracle without azp", []any{"silo", "https://identity.oraclecloud.com/"}, ""},
		{"client ID listed twice", []any{"silo", "silo"}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := newIdP(t)
			idp.Set(func(idp *oidctest.IdP) {
				idp.RotateRefreshTokens = true
				idp.MutateIDToken = func(c map[string]any) {
					c["aud"] = tt.aud
					if tt.azp != "" {
						c["azp"] = tt.azp
					}
				}
			})
			cfg := groupsSettings(idp)
			cfg.connection["provider_logout"] = true
			p := newProvider(t, cfg)
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			recheck(t, p, account, statusActive)

			logout, err := p.EndSessionUrl(t.Context(), &pluginv1.AuthEndSessionUrlRequest{RefreshState: account.GetRefreshState()})
			if err != nil {
				t.Fatal(err)
			}
			if !mustQuery(t, logout.GetUrl()).Has("id_token_hint") {
				t.Error("the logout URL has no ID token hint")
			}

			leaveGroups(idp, "alice")
			recheck(t, p, account, statusNotPermitted)
		})
	}
}
