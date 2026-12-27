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

// An incompatible refresh must preserve a rotated grant so the next check
// can still enforce the group rule.
func TestIncompatibleRefreshBoundsSessionUntilRecovery(t *testing.T) {
	idp := newIdP(t)
	idp.Set(func(i *oidctest.IdP) {
		i.RotateRefreshTokens, i.OmitIDTokenOnRefresh = true, true
		i.Users["alice"].UserinfoClaims = map[string]any{"groups": []any{"silo-users"}}
	})
	p := newProvider(t, groupsSettings(idp))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	idp.Set(func(i *oidctest.IdP) {
		i.Users["alice"].UserinfoClaims["groups"] = []any{}
		i.MutateTokenResponse = func(r map[string]any) { delete(r, "token_type") }
	})
	for range 2 {
		resp := checkAccount(t, p, account)
		requireStatus(t, resp, statusUnsupported)
		requireRotated(t, account, resp)
		if resp.GetAccount().GetExternalSubject() != "" {
			t.Fatal("unusable response confirmed an account")
		}
		account.RefreshState = resp.GetAccount().GetRefreshState()
	}
	idp.Set(func(i *oidctest.IdP) { i.MutateTokenResponse = nil })
	recheck(t, p, account, statusNotPermitted)
}

// An answer to a refresh that has no usable access token confirms nothing. But
// when it brings no other refresh token, the stored one is still current, so
// the outcome is known and a revocation after it still counts as one.
func TestUnusableRefreshAnswerDoesNotHideARevocation(t *testing.T) {
	for name, set := range map[string]func(idp *oidctest.IdP){
		"empty answer": func(idp *oidctest.IdP) { idp.EmptyRefreshAnswer = true },
		"same refresh token": func(idp *oidctest.IdP) {
			idp.EchoRefreshToken = true
			idp.MutateTokenResponse = func(r map[string]any) { delete(r, "access_token") }
		},
		"no refresh token": func(idp *oidctest.IdP) {
			idp.OmitRefreshToken = true
			idp.MutateTokenResponse = func(r map[string]any) { r["token_type"] = "DPoP" }
		},
	} {
		t.Run(name, func(t *testing.T) {
			idp := newIdP(t)
			p := newProvider(t, withLifetime(groupsSettings(idp), "30d"))
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			stored := storedRefreshToken(account)
			idp.Set(set)
			recheck(t, p, account, statusUnsupported)
			if storedRefreshToken(account) != stored {
				t.Fatal("the stored refresh token was not kept")
			}
			idp.Revoke()
			recheck(t, p, account, statusNotPermitted)
		})
	}
}
