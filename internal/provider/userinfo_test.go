package provider

import (
	"strings"
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

func TestMalformedUserinfoSubjectDoesNotRevoke(t *testing.T) {
	idp := newIdP(t)
	p := newProvider(t, baseSettings(idp))
	for _, tc := range []struct {
		name   string
		signed bool
		sub    any
	}{
		{"missing", false, nil},
		{"null", false, nil},
		{"wrong type", true, 42},
		{"empty", true, ""},
		{"blank", false, " "},
		{"overlong", false, strings.Repeat("a", 256)},
		{"non-ASCII", false, "invalid-\u00e9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp.Set(func(idp *oidctest.IdP) {
				idp.RotateRefreshTokens, idp.SignedUserinfo = true, tc.signed
				idp.MutateUserinfo = nil
			})
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			idp.Set(func(idp *oidctest.IdP) {
				idp.MutateUserinfo = func(claims map[string]any) {
					claims["sub"] = tc.sub
					if tc.name == "missing" {
						delete(claims, "sub")
					}
				}
			})
			requireDenial(t, signIn(t, p, idp, "bob").account, pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE, "sub")
			resp := checkAccount(t, p, account)
			requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
			requireRotated(t, account, resp)
			idp.Set(func(idp *oidctest.IdP) { idp.MutateUserinfo = nil })
			account.RefreshState = resp.GetAccount().GetRefreshState()
			requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
		})
	}
}

func TestSignedUserinfoRequiresIssuerAndAudience(t *testing.T) {
	idp := newIdP(t)
	p := newProvider(t, baseSettings(idp))
	idp.Set(func(idp *oidctest.IdP) {
		idp.SignedUserinfo = true
		idp.MutateUserinfo = func(c map[string]any) { c["aud"] = []string{"profile", idp.ClientID} }
	})
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	for _, tc := range []struct {
		name, claim string
		mutate      func(map[string]any)
	}{
		{"missing issuer", "iss", func(c map[string]any) { delete(c, "iss") }},
		{"missing audience", "aud", func(c map[string]any) { delete(c, "aud") }},
		{"wrong audience", "aud", func(c map[string]any) { c["aud"] = "another-client" }},
		{"malformed array", "aud", func(c map[string]any) { c["aud"] = []any{idp.ClientID, nil} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp.Set(func(idp *oidctest.IdP) { idp.MutateUserinfo = tc.mutate })
			requireDenial(t, signIn(t, p, idp, "bob").account,
				pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, "signed userinfo "+tc.claim)
			requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
		})
	}
}
