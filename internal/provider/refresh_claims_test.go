package provider

import (
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

func TestRefreshKeepsOriginalClaimsAcrossRotations(t *testing.T) {
	idp := newIdP(t)
	cfg := baseSettings(idp)
	cfg.connection["trusted_audiences"] = "project\nother"
	const authTime = 1700000000
	idp.Set(func(idp *oidctest.IdP) {
		idp.RotateRefreshTokens = true
		idp.MutateIDToken = func(c map[string]any) {
			c["aud"], c["azp"] = []string{idp.ClientID, "project"}, idp.ClientID
			c["auth_time"] = authTime
		}
	})
	p := newProvider(t, cfg)
	start := signIn(t, p, idp, "alice")
	account := start.account
	requireAccount(t, account)
	nonce := start.init.GetProviderState().GetFields()[stateNonce].GetStringValue()
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
		valid  bool
	}{
		{"omit nonce and auth_time", nil, true},
		{"wrong nonce", func(c map[string]any) { c["nonce"] = "unrelated" }, false},
		{"null nonce", func(c map[string]any) { c["nonce"] = nil }, false},
		{"changed time", func(c map[string]any) { c["auth_time"] = authTime + 1 }, false},
		{"invalid time", func(c map[string]any) { c["auth_time"] = "invalid" }, false},
		{"removed audience", func(c map[string]any) { c["aud"] = idp.ClientID }, false},
		{"different trusted audience", func(c map[string]any) { c["aud"] = []string{"other", idp.ClientID} }, false},
		{"original claims", func(c map[string]any) { c["nonce"], c["auth_time"] = nonce, authTime }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp.Set(func(idp *oidctest.IdP) {
				idp.MutateIDToken = func(c map[string]any) {
					c["aud"], c["azp"] = []string{"project", idp.ClientID}, idp.ClientID
					if tc.mutate != nil {
						tc.mutate(c)
					}
				}
			})
			before := parseRefreshFields(account.GetRefreshState())
			resp := checkAccount(t, newProvider(t, cfg), account)
			requireRotated(t, account, resp)
			if tc.valid {
				requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
			} else {
				requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
				if parseRefreshFields(resp.GetAccount().GetRefreshState()).idToken != before.idToken {
					t.Error("a rejected ID token replaced the logout hint")
				}
			}
			account.RefreshState = resp.GetAccount().GetRefreshState()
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
	requireStatus(t, checkAccount(t, p, legacy), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
}
