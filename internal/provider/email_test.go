package provider

import (
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

func TestEmailVerificationFollowsAddress(t *testing.T) {
	const old = "alice@example.com"
	const updated = "new@example.com"
	verified := map[string]any{"email": old, "email_verified": true}
	for _, tt := range []struct {
		name              string
		idToken, userinfo map[string]any
		wantEmail         string
		wantVerified      *bool
	}{
		{"different address", verified, map[string]any{"email": updated}, updated, nil},
		{"case change", verified, map[string]any{"email": "Alice@example.com"}, "Alice@example.com", nil},
		{"same address", verified, map[string]any{"email": old}, old, ptr(true)},
		{"new pair", verified, map[string]any{"email": updated, "email_verified": "false"}, updated, ptr(false)},
		{"userinfo only", nil, map[string]any{"email": updated, "email_verified": "true"}, updated, ptr(true)},
		{"unpaired userinfo flag", map[string]any{"email": old}, map[string]any{"email_verified": true}, old, nil},
		{"userinfo withdraws the flag", verified, map[string]any{"email_verified": false}, old, ptr(false)},
		{"userinfo withdraws the flag as a string", verified, map[string]any{"email_verified": "False"}, old, ptr(false)},
		{"unreadable userinfo flag", verified, map[string]any{"email_verified": "no"}, old, ptr(true)},
		{"unpaired token flag", map[string]any{"email_verified": true}, map[string]any{"email": updated}, updated, nil},
		{"no address", map[string]any{"email_verified": true}, nil, "", nil},
		{"blank address", verified, map[string]any{"email": "  ", "email_verified": true}, "", nil},
		{"malformed address", verified, map[string]any{"email": []any{updated}, "email_verified": true}, "", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := googleIdP(t)
			idp.AddUser("erin", &oidctest.User{Subject: "erin-sub", IDTokenClaims: tt.idToken, UserinfoClaims: tt.userinfo})
			p := newGoogleProvider(t, idp, baseSettings(idp))
			check := func(account *pluginv1.AuthenticateResponse) {
				t.Helper()
				if account.GetEmail() != tt.wantEmail {
					t.Errorf("email = %q, want %q", account.GetEmail(), tt.wantEmail)
				}
				if tt.wantVerified == nil {
					if account.EmailVerified != nil {
						t.Errorf("email_verified = %v, want unset", account.GetEmailVerified())
					}
				} else if account.EmailVerified == nil || account.GetEmailVerified() != *tt.wantVerified {
					t.Errorf("email_verified = %v, want %v", account.EmailVerified, *tt.wantVerified)
				}
			}
			account := signIn(t, p, idp, "erin").account
			requireAccount(t, account)
			check(account)
			resp := checkAccount(t, p, account)
			requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
			check(resp.GetAccount())
		})
	}
}
