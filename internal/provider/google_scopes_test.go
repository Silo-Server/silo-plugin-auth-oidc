package provider

import (
	"strings"
	"testing"
)

func TestGoogleInitAuthorizeRejectsInvalidScopes(t *testing.T) {
	idp := googleIdP(t)
	for _, tt := range []struct {
		name, scopes    string
		groups, offline bool
	}{
		{"openid alone", "openid", false, true},
		{"API scope alone", "https://www.googleapis.com/auth/calendar.readonly", false, false},
		{"groups switch", "email", true, true},
		{"typed groups", "profile groups", false, false},
		{"typed offline_access with the switch off", "email offline_access", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseSettings(idp)
			cfg.connection["scopes"] = tt.scopes
			cfg.connection["request_groups_scope"] = tt.groups
			cfg.connection["request_offline_access"] = tt.offline
			p := newGoogleProvider(t, idp, cfg)
			resp, err := initAuthorize(t, t.Context(), p, "host-state")
			if err == nil || resp.GetAuthorizeUrl() != "" {
				t.Errorf("InitAuthorize returned a URL of %d bytes and error %v, want no URL and an error", len(resp.GetAuthorizeUrl()), err)
			}
			check := runTest(t, p, cfg)
			if step := stepsByID(check)[stepScopes]; check.GetOk() || step == nil || step.GetOk() {
				t.Errorf("expected a failed scopes step, got %+v", step)
			} else if tt.scopes == "openid" && !strings.Contains(step.GetMessage(), "Add email or profile to Scopes") {
				t.Errorf("missing scope guidance in %q", step.GetMessage())
			}
		})
	}
}

func TestGoogleInitAuthorizeAcceptsIdentityScopes(t *testing.T) {
	idp := googleIdP(t)
	const calendar = "https://www.googleapis.com/auth/calendar.readonly"
	const email = "https://www.googleapis.com/auth/userinfo.email"
	const profile = "https://www.googleapis.com/auth/userinfo.profile"
	for _, tt := range []struct {
		name, scopes, want string
	}{
		{"defaults", "", "openid profile email"},
		{"email only", "email", "openid email"},
		{"profile and API scope", "openid profile " + calendar, "openid profile " + calendar},
		{"email alias", email, "openid " + email},
		{"profile alias", profile, "openid " + profile},
		{"offline_access filtered", "profile offline_access", "openid profile"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseSettings(idp)
			cfg.connection["scopes"] = tt.scopes
			resp, err := initAuthorize(t, t.Context(), newGoogleProvider(t, idp, cfg), "host-state")
			if err != nil {
				t.Fatal(err)
			}
			q := mustQuery(t, resp.GetAuthorizeUrl())
			if q.Get("scope") != tt.want || q.Get("access_type") != "offline" {
				t.Errorf("scope = %q, access_type = %q, want %q and offline", q.Get("scope"), q.Get("access_type"), tt.want)
			}
		})
	}
}

func TestGoogleScopeRequirementsDoNotApplyToOtherIssuers(t *testing.T) {
	idp := newIdP(t)
	for _, scopes := range []string{"openid", "openid groups offline_access"} {
		cfg := baseSettings(idp)
		cfg.connection["scopes"] = scopes
		cfg.connection["request_offline_access"] = false
		resp, err := initAuthorize(t, t.Context(), newProvider(t, cfg), "host-state")
		if err != nil {
			t.Fatal(err)
		}
		if got := mustQuery(t, resp.GetAuthorizeUrl()).Get("scope"); got != scopes {
			t.Errorf("scope = %q, want %q", got, scopes)
		}
	}
}

func TestGoogleInvalidScopesDoNotInterruptExistingGrants(t *testing.T) {
	idp := googleIdP(t)
	cfg := baseSettings(idp)
	p := newGoogleProvider(t, idp, cfg)
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	cfg.connection["scopes"] = "openid"
	if err := p.Configure(t.Context(), cfg.entries(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := initAuthorize(t, t.Context(), p, "host-state"); err == nil {
		t.Error("sign-in started with invalid scopes")
	}
	recheck(t, p, account, statusActive)
}
