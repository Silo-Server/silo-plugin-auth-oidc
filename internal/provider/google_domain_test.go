package provider

import (
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

func TestGoogleDomainRulesUseOnlyTheIDToken(t *testing.T) {
	idp := googleIdP(t)
	cfg := baseSettings(idp)
	cfg.claims = map[string]any{"groups": "hd"}
	cfg.access = map[string]any{"allowed_groups": "EXAMPLE.COM", "admin_groups": "example.com"}
	p := newGoogleProvider(t, idp, cfg)

	for _, tt := range []struct {
		name string
		hd   any
	}{
		{"missing", nil},
		{"different domain", "other.example"},
		{"subdomain", "sub.example.com"},
		{"list", []any{"example.com"}},
		{"role map", map[string]any{"example.com": true}},
		{"group path", "/example.com"},
		{"principal", "example.com@other.example"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			claims := map[string]any{}
			if tt.hd != nil {
				claims["hd"] = tt.hd
			}
			idp.AddUser(tt.name, &oidctest.User{
				Subject: tt.name, IDTokenClaims: claims,
				UserinfoClaims: map[string]any{"hd": "example.com"},
			})
			requireDenial(t, signIn(t, p, idp, tt.name).account, pluginv1.AuthDenial_AUTH_DENIAL_NOT_PERMITTED, "")
		})
	}

	// Userinfo can update a profile, but cannot remove the signed domain.
	idp.AddUser("member", &oidctest.User{
		Subject: "member", IDTokenClaims: map[string]any{"hd": "example.com"},
		UserinfoClaims: map[string]any{"hd": "other.example", "name": "Member"},
	})
	account := signIn(t, p, idp, "member").account
	requireAccount(t, account)
	if account.GetManagedRole() != pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_ADMIN || account.GetDisplayName() != "Member" {
		t.Errorf("role = %v, name = %q", account.GetManagedRole(), account.GetDisplayName())
	}
	if groups := account.GetGroupMembership().GetGroups(); len(groups) != 1 || groups[0].GetId() != "example.com" {
		t.Errorf("membership = %v, want the signed domain", groups)
	}
	// The path shorthand supported for Keycloak groups is not a domain.
	cfg.access["allowed_groups"] = "/example.com"
	pathRule := newGoogleProvider(t, idp, cfg)
	requireDenial(t, signIn(t, pathRule, idp, "member").account, pluginv1.AuthDenial_AUTH_DENIAL_NOT_PERMITTED, "allowed group")

	idp.Set(func(i *oidctest.IdP) {
		i.Users["member"].UserinfoClaims["hd"] = "example.com"
		i.OmitIDTokenOnRefresh = true
	})
	if resp := recheck(t, p, account, statusUnsupported); storedRefreshToken(resp.GetAccount()) == "" {
		t.Error("missing ID token lost the refresh state")
	}
	idp.Set(func(i *oidctest.IdP) {
		i.OmitIDTokenOnRefresh = false
		i.Users["member"].IDTokenClaims["hd"] = []any{"example.com"}
	})
	if resp := recheck(t, p, account, statusUnsupported); storedRefreshToken(resp.GetAccount()) == "" {
		t.Error("malformed domain lost the refresh state")
	}
	idp.Set(func(i *oidctest.IdP) { delete(i.Users["member"].IDTokenClaims, "hd") })
	recheck(t, p, account, statusNotPermitted)
}

func TestGoogleDomainAdminAndMembership(t *testing.T) {
	idp := googleIdP(t)
	cfg := baseSettings(idp)
	cfg.claims = map[string]any{"groups": "hd"}
	cfg.access = map[string]any{"admin_groups": "example.com"}
	idp.AddUser("member", &oidctest.User{
		Subject: "member", IDTokenClaims: map[string]any{"hd": "example.com"},
		UserinfoClaims: map[string]any{"hd": "example.com"},
	})
	p := newGoogleProvider(t, idp, cfg)
	account := signIn(t, p, idp, "member").account
	requireAccount(t, account)
	idp.Set(func(i *oidctest.IdP) { delete(i.Users["member"].IDTokenClaims, "hd") })
	resp := checkAccountRequiringGroups(t, p, account)
	requireStatus(t, resp, statusActive)
	got := resp.GetAccount()
	if got.GetManagedRole() != pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_USER || len(got.GetGroups()) != 0 {
		t.Errorf("role = %v, groups = %v after leaving the domain", got.GetManagedRole(), got.GetGroups())
	}
	if membership := got.GetGroupMembership(); membership == nil || len(membership.GetGroups()) != 0 ||
		membership.GetSource() != account.GetGroupMembership().GetSource() {
		t.Errorf("membership = %v, want verified empty membership from the same source", membership)
	}

	// Even without local group rules, Silo can require membership for its
	// own access decisions. Userinfo alone cannot supply it.
	cfg.access = nil
	p = newGoogleProvider(t, idp, cfg)
	idp.Set(func(i *oidctest.IdP) { i.OmitIDTokenOnRefresh = true })
	requireStatus(t, checkAccountRequiringGroups(t, p, got), statusUnsupported)
	if active := recheck(t, p, got, statusActive); active.GetAccount().GetGroupMembership() != nil {
		t.Error("reported a domain without a fresh ID token")
	}
}

func TestOtherIssuersCanSupplyHDThroughUserinfo(t *testing.T) {
	idp := newIdP(t)
	cfg := baseSettings(idp)
	cfg.claims = map[string]any{"groups": "hd"}
	cfg.access = map[string]any{"allowed_groups": "example.com"}
	idp.Set(func(i *oidctest.IdP) {
		i.Users["alice"].UserinfoClaims = map[string]any{"hd": "example.com"}
		i.OmitIDTokenOnRefresh = true
	})
	p := newProvider(t, cfg)
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	recheck(t, p, account, statusActive)
}
