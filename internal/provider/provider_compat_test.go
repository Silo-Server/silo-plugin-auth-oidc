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

// Keycloak moves auth_time forward when the person enters the password again
// for another application in the same browser session. The offline session in
// its database keeps the older value, so a restart moves it back.
func TestProviderMovesAuthTime(t *testing.T) {
	const signedIn = 1_700_000_000
	idp := newIdP(t)
	authTime := func(value any) {
		idp.Set(func(idp *oidctest.IdP) {
			idp.RotateRefreshTokens = true
			idp.MutateIDToken = func(c map[string]any) { c["auth_time"] = value }
		})
	}
	p := newProvider(t, groupsSettings(idp))
	authTime(signedIn)
	alice, bob := signIn(t, p, idp, "alice").account, signIn(t, p, idp, "bob").account
	requireAccount(t, alice)
	requireAccount(t, bob)
	for _, value := range []any{signedIn + 600, signedIn - 600, "1700000000", nil} {
		authTime(value)
		recheck(t, p, alice, statusActive)
	}

	idp.Set(func(idp *oidctest.IdP) { idp.Users["bob"].IDTokenClaims["groups"] = []any{"silo-users"} })
	if role := recheck(t, p, bob, statusActive).GetAccount().GetManagedRole(); role != pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_USER {
		t.Errorf("managed_role = %s after bob left the admin group, want USER", role)
	}
	leaveGroups(idp, "alice")
	recheck(t, p, alice, statusNotPermitted)
}

// Keycloak builds aud from its current mappers, so an administrator's change
// also reaches the tokens of people who signed in before it.
func TestProviderChangesAudiencesLater(t *testing.T) {
	idp := newIdP(t)
	idp.Set(func(idp *oidctest.IdP) { idp.RotateRefreshTokens = true })
	p := newProvider(t, groupsSettings(idp))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	for _, aud := range []any{[]any{"silo", "account"}, []any{"another-client", "silo"}, "silo"} {
		idp.Set(func(idp *oidctest.IdP) {
			idp.MutateIDToken = func(c map[string]any) { c["aud"], c["azp"] = aud, "silo" }
		})
		recheck(t, p, account, statusActive)
	}
	leaveGroups(idp, "alice")
	recheck(t, p, account, statusNotPermitted)
}
