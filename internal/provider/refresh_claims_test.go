package provider

import (
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

func TestRefreshKeepsOriginalNonceAcrossRotations(t *testing.T) {
	idp := newIdP(t)
	idp.Set(func(idp *oidctest.IdP) { idp.RotateRefreshTokens = true })
	cfg := baseSettings(idp)
	start := signIn(t, newProvider(t, cfg), idp, "alice")
	account := start.account
	requireAccount(t, account)
	nonce := start.init.GetProviderState().GetFields()[stateNonce].GetStringValue()
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
		valid  bool
	}{
		{"omitted", nil, true},
		{"empty", func(c map[string]any) { c["nonce"] = "" }, false},
		{"null", func(c map[string]any) { c["nonce"] = nil }, false},
		{"number", func(c map[string]any) { c["nonce"] = 42 }, false},
		{"array", func(c map[string]any) { c["nonce"] = []string{nonce} }, false},
		{"unrelated", func(c map[string]any) { c["nonce"] = "unrelated" }, false},
		{"original", func(c map[string]any) { c["nonce"] = nonce }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp.Set(func(idp *oidctest.IdP) { idp.MutateIDToken = tc.mutate })
			before := parseRefreshFields(account.GetRefreshState())
			resp := checkAccount(t, newProvider(t, cfg), account)
			requireRotated(t, account, resp)
			// Saved first, so that a failing row does not fail the next ones.
			account.RefreshState = resp.GetAccount().GetRefreshState()
			if tc.valid {
				requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
			} else {
				requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
				if parseRefreshFields(account.GetRefreshState()).idToken != before.idToken {
					t.Error("a rejected ID token replaced the logout hint")
				}
			}
		})
	}
}

func TestGoogleRefreshNonceAfterOmission(t *testing.T) {
	idp := googleIdP(t)
	p := newGoogleProvider(t, idp, baseSettings(idp))
	login := signIn(t, p, idp, "alice")
	requireAccount(t, login.account)
	// A Google refresh can omit the nonce and spell aud as a list.
	idp.Set(func(idp *oidctest.IdP) {
		idp.MutateIDToken = func(c map[string]any) { c["aud"] = []string{idp.ClientID} }
	})
	first := checkAccount(t, p, login.account)
	requireStatus(t, first, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	idp.Set(func(idp *oidctest.IdP) {
		idp.MutateIDToken = func(c map[string]any) {
			c["nonce"] = login.init.GetProviderState().GetFields()[stateNonce].GetStringValue()
		}
	})
	requireStatus(t, checkAccount(t, p, first.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	// A legacy state that already lost the original nonce cannot verify it.
	legacy := withStateFields(t, first.GetAccount(), func(fields map[string]any) { delete(fields, refreshNonce) })
	requireStatus(t, checkAccount(t, p, legacy), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
}

// A refreshed ID token that names another person, client, issuer or sign-in
// is no outage: Silo would keep the sessions for as long as it arrives. Its
// absolute session age applies instead, and once the provider names the grant
// again, the checks recover without a new sign-in. A token that only fails to
// verify may be fine next time, so it still counts as an outage.
func TestRefreshedIDTokenForAnotherGrant(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(map[string]any)
		want   pluginv1.CheckAccountStatus
	}{
		{"another person", func(c map[string]any) { c["sub"] = "someone-else" }, statusUnsupported},
		{"no person", func(c map[string]any) { delete(c, "sub") }, statusUnsupported},
		{"another audience only", func(c map[string]any) { c["aud"] = "another-client" }, statusUnsupported},
		{"another authorized party", func(c map[string]any) { c["azp"] = "another-client" }, statusUnsupported},
		{"another issuer", func(c map[string]any) { c["iss"] = "https://another.example" }, statusUnsupported},
		{"another sign-in", func(c map[string]any) { c["nonce"] = "unrelated" }, statusUnsupported},
		{"expired", func(c map[string]any) { c["exp"] = 1_700_000_000 }, statusUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := newIdP(t)
			idp.Set(func(idp *oidctest.IdP) { idp.RotateRefreshTokens = true })
			p := newProvider(t, groupsSettings(idp))
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			idToken := parseRefreshFields(account.GetRefreshState()).idToken

			idp.Set(func(idp *oidctest.IdP) { idp.MutateIDToken = tt.mutate })
			for range 2 {
				resp := checkAccount(t, p, account)
				requireStatus(t, resp, tt.want)
				requireRotated(t, account, resp)
				account.RefreshState = resp.GetAccount().GetRefreshState()
				if parseRefreshFields(account.GetRefreshState()).idToken != idToken {
					t.Fatal("a refused ID token replaced the stored one")
				}
			}

			idp.Set(func(idp *oidctest.IdP) { idp.MutateIDToken = nil })
			recheck(t, p, account, statusActive)
			leaveGroups(idp, "alice")
			recheck(t, p, account, statusNotPermitted)
		})
	}
}
