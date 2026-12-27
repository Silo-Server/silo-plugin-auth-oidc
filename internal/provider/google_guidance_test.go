package provider

import (
	"strings"
	"testing"
)

func TestGoogleTestingLifetimeGuidance(t *testing.T) {
	idp := googleIdP(t)
	p := googleProvider(idp)
	const identity = "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile"
	const extra = identity + " https://www.googleapis.com/auth/drive.readonly"
	for _, tt := range []struct {
		name, scopes, maxLifetime string
		testingCap                bool
	}{
		{"standard scopes", "openid email profile", "", false},
		{"userinfo aliases", identity, "", false},
		{"extra scope without cap", extra, "", true},
		{"extra scope with cap", extra, "7d", true},
		{"extra scope with a longer cap", extra, "30d", true},
		{"scopes reduced with old cap", identity, "7d", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := withMaxLifetime(baseSettings(idp), tt.maxLifetime)
			cfg.connection["scopes"] = tt.scopes
			resp := runTest(t, p, cfg)
			if !resp.GetOk() {
				t.Fatalf("connection test failed: %+v", resp.GetSteps())
			}
			msg := stepsByID(resp)[stepScopes].GetMessage()
			if strings.Contains(msg, "in Testing") != tt.testingCap {
				t.Errorf("want the Testing limit named=%v in %q", tt.testingCap, msg)
			}
			wantSetCap := tt.testingCap && tt.maxLifetime == ""
			if strings.Contains(msg, "set Refresh token absolute lifetime to 7d") != wantSetCap {
				t.Errorf("want set-7d prompt=%v in %q", wantSetCap, msg)
			}
			if wantAtMost := tt.testingCap && tt.maxLifetime == "30d"; strings.Contains(msg, "at most 7d") != wantAtMost {
				t.Errorf("want at-most-7d note=%v in %q", wantAtMost, msg)
			}
			if wantCovers := tt.testingCap && tt.maxLifetime == "7d"; strings.Contains(msg, "That covers") != wantCovers {
				t.Errorf("want the cap confirmed=%v in %q", wantCovers, msg)
			}
			if wantNoLimit := !tt.testingCap && tt.maxLifetime != ""; strings.Contains(msg, "no such limit") != wantNoLimit {
				t.Errorf("want the note that these scopes have no limit=%v in %q", wantNoLimit, msg)
			}
			if !tt.testingCap && strings.Contains(msg, "Not advertised") {
				t.Errorf("identity scopes flagged as unknown: %q", msg)
			}
			if tt.testingCap || tt.maxLifetime != "" {
				if !strings.Contains(msg, "keep the cap for one more day") || !strings.Contains(msg, "then clear it") || strings.Contains(msg, "8 days") {
					t.Errorf("missing or unsafe advice on removing the cap: %q", msg)
				}
			}
		})
	}
}

func TestGoogleDisabledOfflineAccessGuidance(t *testing.T) {
	idp := googleIdP(t)
	cfg := baseSettings(idp)
	cfg.connection["request_offline_access"] = false
	msg := stepsByID(runTest(t, googleProvider(idp), cfg))[stepScopes].GetMessage()
	for _, want := range []string{"stored refresh token", "next sign-in", "absolute age limit", "account picker"} {
		if !strings.Contains(msg, want) {
			t.Errorf("scopes message lacks %q: %q", want, msg)
		}
	}
}

func TestGoogleScopeAliasesAreIssuerSpecific(t *testing.T) {
	idp := newIdP(t)
	cfg := baseSettings(idp)
	cfg.connection["scopes"] = "openid https://www.googleapis.com/auth/userinfo.email"
	msg := stepsByID(runTest(t, New(nil), cfg))[stepScopes].GetMessage()
	if !strings.Contains(msg, "Not advertised by the provider: https://www.googleapis.com/auth/userinfo.email") || strings.Contains(msg, "Testing") {
		t.Errorf("unexpected scope guidance for another issuer: %q", msg)
	}
}

func TestGoogleConnectionTestAccountKey(t *testing.T) {
	idp := googleIdP(t)
	cfg := baseSettings(idp)
	cfg.claims = map[string]any{"subject": SubjectEntra}
	resp := runTest(t, googleProvider(idp), cfg)
	step := lastStep(resp)
	if resp.GetOk() || step.GetId() != stepSettings || step.GetOk() ||
		!strings.Contains(step.GetMessage(), "Set Account key to Automatic or Issuer and subject") {
		t.Fatalf("expected a settings failure with the Google account key choices: %+v", resp.GetSteps())
	}

	if resp := runTest(t, New(nil), cfg); !resp.GetOk() {
		t.Errorf("Entra selection rejected at another issuer: %+v", resp.GetSteps())
	}
	cfg.claims["subject"] = SubjectStandard
	if resp := runTest(t, googleProvider(idp), cfg); !resp.GetOk() {
		t.Errorf("issuer and subject rejected at Google: %+v", resp.GetSteps())
	}
}

// groups and offline_access fail the scopes step when actually sent. Each
// error names the setting to change, without the advice for Testing projects.
func TestGoogleConnectionTestRejectsForeignScopes(t *testing.T) {
	idp := googleIdP(t)
	for _, tt := range []struct {
		name         string
		edit         func(connection map[string]any)
		want, absent string
	}{
		{"the groups switch", func(c map[string]any) { c["request_groups_scope"] = true },
			"Google has no groups scope and is reported to refuse a sign-in that asks for it: turn Request the groups scope off.", "remove groups from Scopes"},
		{"groups typed into Scopes", func(c map[string]any) { c["scopes"] = "openid email profile groups" },
			"asks for it: remove groups from Scopes.", "turn Request the groups scope off"},
		{"the switch and Scopes", func(c map[string]any) { c["request_groups_scope"], c["scopes"] = true, "openid email profile groups" },
			"asks for it: turn Request the groups scope off and remove groups from Scopes.", "Not advertised"},
		// Google's own note stands in for the general one about scopes the
		// provider does not advertise.
		{"offline_access typed with the switch off", func(c map[string]any) {
			c["request_offline_access"], c["scopes"] = false, "openid email profile offline_access"
		}, "Google has no offline_access scope and is reported to refuse a sign-in that asks for it:" +
			" remove offline_access from Scopes; Request offline access sends access_type=offline instead.", "Not advertised"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseSettings(idp)
			tt.edit(cfg.connection)
			resp := runTest(t, googleProvider(idp), cfg)
			step := stepsByID(resp)[stepScopes]
			if resp.GetOk() || step == nil || step.GetOk() {
				t.Fatalf("expected a failed scopes step: %+v", resp.GetSteps())
			}
			msg := step.GetMessage()
			if !strings.Contains(msg, tt.want) || strings.Contains(msg, tt.absent) || strings.Contains(msg, "in Testing") {
				t.Errorf("want %q, without %q and without the Testing advice, in %q", tt.want, tt.absent, msg)
			}
		})
	}
}

// Google's notes belong to Google's issuer. Another issuer that asks for
// groups and offline_access gets none of them.
func TestGoogleNotesAreForGooglesIssuerOnly(t *testing.T) {
	idp := newIdP(t)
	for _, offline := range []bool{true, false} {
		cfg := baseSettings(idp)
		cfg.connection["request_groups_scope"] = true
		cfg.connection["request_offline_access"] = offline
		cfg.connection["scopes"] = "openid email profile offline_access"
		cfg.access = map[string]any{"allowed_groups": "silo-users"}
		resp := runTest(t, New(nil), cfg)
		if !resp.GetOk() {
			t.Fatalf("connection test failed: %+v", resp.GetSteps())
		}
		if msg := stepsByID(resp)[stepScopes].GetMessage(); strings.Contains(msg, "Google") || strings.Contains(msg, "account picker") {
			t.Errorf("offline=%v: another issuer's scopes message has Google's notes: %q", offline, msg)
		}
	}
}

// The limits Google documents are compared with the settings at their exact
// values: six months is 180d, the Testing limit is 7d.
func TestGoogleLifetimeNoteBoundaries(t *testing.T) {
	idp := googleIdP(t)
	const calendar = "openid email profile https://www.googleapis.com/auth/calendar.readonly"
	for _, tt := range []struct {
		name         string
		edit         func(connection map[string]any)
		want, absent string
	}{
		{"181d is above six months", func(c map[string]any) { c["refresh_token_lifetime"] = "181d" },
			"longer than Google's six months", "Refresh token lifetime is not set"},
		{"180d is not", func(c map[string]any) { c["refresh_token_lifetime"] = "180d" },
			"Refresh token lifetime is 180d", "longer than Google's six months"},
		{"a cap of 8d is above the Testing limit", func(c map[string]any) {
			c["scopes"], c["refresh_token_max_lifetime"] = calendar, "8d"
		}, "at most 7d", "That covers"},
		{"a cap of 7d is not", func(c map[string]any) {
			c["scopes"], c["refresh_token_max_lifetime"] = calendar, "7d"
		}, "That covers", "at most 7d"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseSettings(idp)
			tt.edit(cfg.connection)
			resp := runTest(t, googleProvider(idp), cfg)
			if !resp.GetOk() {
				t.Fatalf("connection test failed: %+v", resp.GetSteps())
			}
			msg := stepsByID(resp)[stepScopes].GetMessage()
			if !strings.Contains(msg, tt.want) || strings.Contains(msg, tt.absent) {
				t.Errorf("want %q and not %q in %q", tt.want, tt.absent, msg)
			}
		})
	}
}

// Each Google sentence carries a fact and a remedy. The retired advice about
// Session age claims does not come back.
func TestGoogleConnectionTestPhrases(t *testing.T) {
	idp := googleIdP(t)
	for _, tt := range []struct {
		name string
		edit func(connection map[string]any)
		want []string
	}{
		{"default", func(map[string]any) {}, []string{
			"Silo creates an account for each new person unless Create accounts on first sign-in is off",
			"Google cannot be asked to make a signed-in person log in again",
			"Google may end a refresh token that goes unused for six months",
			"counts Refresh token lifetime from the last successful refresh",
		}},
		{"consent set", func(c map[string]any) { c["prompt"] = "consent" }, []string{"switch back to Provider default once"}},
		{"long lifetime", func(c map[string]any) { c["refresh_token_lifetime"] = "365d" }, []string{"count as revoked too; set it to 180d"}},
		{"cap set", func(c map[string]any) { c["refresh_token_max_lifetime"] = "7d" }, []string{
			"counts as expiry, not as a revocation",
			"keep the cap for one more day (or for Silo's re-check interval plus an hour, if that is longer), then clear it",
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseSettings(idp)
			tt.edit(cfg.connection)
			resp := runTest(t, googleProvider(idp), cfg)
			if !resp.GetOk() {
				t.Fatalf("connection test failed: %+v", resp.GetSteps())
			}
			msg := stepsByID(resp)[stepScopes].GetMessage()
			for _, want := range tt.want {
				if !strings.Contains(msg, want) {
					t.Errorf("scopes message lacks %q: %q", want, msg)
				}
			}
			for _, retired := range []string{"Session age claims", "auth_time", "replaced or dropped"} {
				if strings.Contains(msg, retired) {
					t.Errorf("scopes message still has %q: %q", retired, msg)
				}
			}
		})
	}
}

// Who can sign in depends on the Allowed groups rule. Google sends no groups
// claim, so a rule on the default claim refuses everyone, and a rule on
// another claim, such as hd, admits only its matches.
func TestGoogleConnectionTestNamesWhoCanSignIn(t *testing.T) {
	idp := googleIdP(t)
	for _, tt := range []struct {
		name           string
		claims, access map[string]any
		wantOK         bool
		want, absent   string
	}{
		{"no rule", nil, nil, true, "anyone with a Google Account sign in, and Silo creates", "groups"},
		{"admin groups on the default groups claim", nil, map[string]any{"admin_groups": "silo-admins"}, true,
			"is off. Google sends no groups claim, so the Admin groups rule makes everyone a regular user.", "Allowed groups"},
		{"admin groups on hd", map[string]any{"groups": "hd"}, map[string]any{"admin_groups": "example.com"}, true,
			"anyone with a Google Account sign in, and Silo creates", "Admin groups"},
		{"allowed groups on the default claim", nil, map[string]any{"allowed_groups": "silo-users"}, false,
			"Allowed groups rule refuses every sign-in", "anyone with a Google Account"},
		{"a rule on the default groups claim", nil, map[string]any{"allowed_groups": "silo-users", "admin_groups": "silo-admins"}, false,
			" Google sends no groups claim, so the Allowed groups rule refuses every sign-in;" +
				" to admit one organization, set Groups claim to hd and enter its domain under Allowed groups.", "Admin groups"},
		{"a rule on hd", map[string]any{"groups": "hd"}, map[string]any{"allowed_groups": "example.com"}, true,
			"Allowed groups admits only the Google Accounts whose hd claim matches.", "anyone with a Google Account"},
		// With a scope beyond the identity ones, a project in Testing admits
		// only its test users.
		{"no rule and an extra scope", nil, nil, true,
			"anyone with a Google Account sign in (while the project is in Testing, only its listed test users), and Silo creates", "groups"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseSettings(idp)
			cfg.claims, cfg.access = tt.claims, tt.access
			if strings.Contains(tt.name, "extra scope") {
				cfg.connection["scopes"] = "openid email profile https://www.googleapis.com/auth/calendar.readonly"
			}
			resp := runTest(t, googleProvider(idp), cfg)
			step := stepsByID(resp)[stepScopes]
			if resp.GetOk() != tt.wantOK || step == nil || step.GetOk() != tt.wantOK {
				t.Fatalf("want connection and scopes ok=%v: %+v", tt.wantOK, resp.GetSteps())
			}
			msg := step.GetMessage()
			if !strings.Contains(tt.name, "extra scope") && strings.Contains(msg, "test users") {
				t.Error("the Testing limit on who can sign in is named without a scope beyond the identity ones")
			}
			if !strings.Contains(msg, tt.want) || strings.Contains(msg, tt.absent) {
				t.Errorf("want %q and not %q in %q", tt.want, tt.absent, msg)
			}
		})
	}
}
