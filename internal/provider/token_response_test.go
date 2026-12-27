package provider

import (
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

func TestTokenResponseRequiresBearerCredentials(t *testing.T) {
	idp := newIdP(t)
	p := newProvider(t, baseSettings(idp))
	idp.Set(func(idp *oidctest.IdP) {
		idp.RotateRefreshTokens = true
		idp.MutateTokenResponse = func(r map[string]any) { r["token_type"] = "bEaReR" }
	})
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	for _, tc := range []struct {
		name, reason string
		mutate       func(map[string]any)
	}{
		{"missing type", "token_type", func(r map[string]any) { delete(r, "token_type") }},
		{"unsupported type", "token_type", func(r map[string]any) { r["token_type"] = "DPoP" }},
		{"malformed type", "invalid token response", func(r map[string]any) { r["token_type"] = 42 }},
		{"missing credential", "access_token", func(r map[string]any) { delete(r, "access_token") }},
		{"invalid credential", "access_token", func(r map[string]any) { r["access_token"] = " " }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp.Set(func(idp *oidctest.IdP) { idp.MutateTokenResponse = tc.mutate })
			_, hits := idp.Counts()
			requireDenial(t, signIn(t, p, idp, "bob").account, pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE, tc.reason)
			resp := checkAccount(t, p, account)
			requireStatus(t, resp, statusUnsupported)
			requireRotated(t, account, resp)
			if _, got := idp.Counts(); got != hits {
				t.Error("used an invalid token response for UserInfo")
			}
			account.RefreshState = resp.GetAccount().GetRefreshState()
		})
	}
	idp.Set(func(idp *oidctest.IdP) { idp.MutateTokenResponse = nil })
	requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
}

func TestTokenResponseWithoutUserinfo(t *testing.T) {
	idp := newIdP(t)
	idp.Set(func(idp *oidctest.IdP) {
		idp.MutateDiscovery = func(d map[string]any) { delete(d, "userinfo_endpoint") }
	})
	p := newProvider(t, baseSettings(idp))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	// An answer without any token confirms nothing.
	idp.Set(func(idp *oidctest.IdP) {
		idp.EmptyRefreshAnswer = true
		idp.MutateTokenResponse = func(r map[string]any) { delete(r, "access_token"); delete(r, "id_token") }
	})
	requireDenial(t, signIn(t, p, idp, "alice").account, pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE, "access_token")
	resp := checkAccount(t, p, account)
	requireStatus(t, resp, statusUnsupported)
	if storedRefreshToken(resp.GetAccount()) != storedRefreshToken(account) {
		t.Error("lost the current grant on an empty response")
	}
	idp.Set(func(idp *oidctest.IdP) {
		idp.EmptyRefreshAnswer = false
		idp.OmitIDTokenOnRefresh = true
		idp.MutateTokenResponse = func(r map[string]any) { r["access_token"] = " " }
	})
	requireStatus(t, checkAccount(t, p, account), statusUnsupported)
}
