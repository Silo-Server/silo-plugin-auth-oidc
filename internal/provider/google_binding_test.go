package provider

import (
	"bytes"
	"strings"
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidc"
	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

// discoveryCount is the number of discovery requests idp has answered.
func discoveryCount(idp *oidctest.IdP) (n int) {
	idp.Set(func(idp *oidctest.IdP) { n = idp.DiscoveryHits })
	return n
}

// A known issuer mismatch can be decided before contacting the new provider.
func requireNoCheckRequests(t *testing.T, idp *oidctest.IdP) {
	t.Helper()
	var discovery int
	idp.Set(func(idp *oidctest.IdP) { discovery = idp.DiscoveryHits })
	jwks, userinfo := idp.Counts()
	if tokens := tokenCount(idp); discovery != 0 || jwks != 0 || tokens != 0 || userinfo != 0 {
		t.Errorf("unexpected provider calls: discovery=%d JWKS=%d token=%d userinfo=%d", discovery, jwks, tokens, userinfo)
	}
}

func TestGoogleCheckAfterSwitchFromRotatingProvider(t *testing.T) {
	old := newIdP(t)
	old.Set(func(idp *oidctest.IdP) { idp.RotateRefreshTokens = true })
	p := newProvider(t, baseSettings(old))
	account := signIn(t, p, old, "alice").account
	requireAccount(t, account)
	// Simulate Silo losing the answer after the provider spent the token.
	// Returning that state again would tell Silo the token is still current.
	requireRotated(t, account, checkAccount(t, p, account))

	for _, clientID := range []string{old.ClientID, "new-client"} {
		t.Run(clientID, func(t *testing.T) {
			google := googleIdP(t)
			google.Set(func(idp *oidctest.IdP) { idp.ClientID = clientID })
			resp := checkAccount(t, newGoogleProvider(t, google, baseSettings(google)), account)
			requireNoCheckRequests(t, google)
			requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
			if resp.GetAccount().GetRefreshState() != nil {
				t.Error("a check with another issuer settled the lost refresh answer")
			}
		})
	}
}

func TestGoogleCheckAfterIssuerChangeWithUnavailableKeys(t *testing.T) {
	google := googleIdP(t)
	account := signIn(t, newGoogleProvider(t, google, baseSettings(google)), google, "alice").account
	requireAccount(t, account)
	other := newIdP(t)
	other.Set(func(idp *oidctest.IdP) { idp.JWKSStatus = 503 })
	resp := checkAccount(t, newGoogleProvider(t, google, baseSettings(other)), account)
	requireNoCheckRequests(t, other)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	if !proto.Equal(resp.GetAccount().GetRefreshState(), account.GetRefreshState()) {
		t.Error("the Google refresh state was not returned unchanged")
	}
}

// A known issuer or client change still bounds session age when another
// setting prevents the plugin from building a client. Incomplete settings
// alone leave the grant available for retry.
func TestGoogleGrantMismatchWithInvalidSettings(t *testing.T) {
	idp := googleIdP(t)
	account := signIn(t, newGoogleProvider(t, idp, baseSettings(idp)), idp, "alice").account
	requireAccount(t, account)
	if storedRefreshToken(account) == "" {
		t.Fatal("the sign-in kept no refresh token")
	}
	for _, tc := range []struct {
		name, issuer, clientID string
		shortSecret            bool
		want                   pluginv1.CheckAccountStatus
	}{
		{"changed client and invalid HS256 secret", idp.Issuer, "new-client", true, statusUnsupported},
		{"issuer missing its scheme", strings.TrimPrefix(idp.Issuer, "https://"), idp.ClientID, false, statusUnsupported},
		{"changed client with no issuer", "", "new-client", false, statusUnsupported},
		{"changed issuer with no client", "https://other.example", "", false, statusUnsupported},
		{"matching grant and invalid HS256 secret", idp.Issuer, idp.ClientID, true, statusUnavailable},
		{"missing issuer", "", idp.ClientID, false, statusUnavailable},
		{"missing client", idp.Issuer, "", false, statusUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseSettings(idp)
			cfg.connection["issuer_url"], cfg.connection["client_id"] = tc.issuer, tc.clientID
			if tc.shortSecret {
				cfg.connection["allow_hs256"], cfg.connection["client_secret"] = true, "short"
			}
			idp.Set(func(i *oidctest.IdP) {
				i.DiscoveryHits, i.JWKSFetches, i.UserinfoHits, i.Tokens = 0, 0, 0, nil
			})
			resp := checkAccount(t, newGoogleProvider(t, idp, cfg), account)
			requireNoCheckRequests(t, idp)
			requireStatus(t, resp, tc.want)
			if !proto.Equal(resp.GetAccount().GetRefreshState(), account.GetRefreshState()) {
				t.Error("the Google refresh state was not returned unchanged")
			}
		})
	}
}

func TestGoogleCheckRequiresOriginalClient(t *testing.T) {
	google := googleIdP(t)
	const other = "second-audience"
	google.Set(func(idp *oidctest.IdP) {
		idp.MutateIDToken = func(claims map[string]any) {
			claims["aud"] = []string{idp.ClientID, other}
			claims["azp"] = idp.ClientID
		}
	})
	p := newGoogleProvider(t, google, baseSettings(google))
	account := signIn(t, p, google, "alice").account
	requireAccount(t, account)
	tokens := tokenCount(google)
	cfg := baseSettings(google)
	cfg.connection["client_id"] = other
	cfg.connection["provider_logout"] = true
	second := newGoogleProvider(t, google, cfg)
	resp := checkAccount(t, second, account)
	if tokenCount(google) != tokens {
		t.Error("a second audience redeemed a token issued to the original authorized party")
	}
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	if !proto.Equal(resp.GetAccount().GetRefreshState(), account.GetRefreshState()) {
		t.Error("the original client's refresh state was not preserved")
	}
	requireLogoutHint(t, second, account, false)
}

func TestGoogleCheckRequiresReadableStoredIDToken(t *testing.T) {
	google := googleIdP(t)
	p := newGoogleProvider(t, google, baseSettings(google))
	account := signIn(t, p, google, "alice").account
	requireAccount(t, account)
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"missing", func(fields map[string]any) { delete(fields, refreshIDToken) }},
		{"unreadable", func(fields map[string]any) { fields[refreshIDToken] = "malformed" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tokens := tokenCount(google)
			resp := checkAccount(t, p, withStateFields(t, account, tc.edit))
			if tokenCount(google) != tokens {
				t.Error("presented a refresh token without establishing its issuer and client")
			}
			requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
		})
	}
}

func TestGoogleLogoutHintRequiresMatchingIssuerAndClient(t *testing.T) {
	google := googleIdP(t)
	google.Set(func(idp *oidctest.IdP) {
		idp.MutateIDToken = func(claims map[string]any) {
			claims["iss"] = strings.TrimPrefix(idp.Issuer, "https://")
		}
	})
	account := signIn(t, newGoogleProvider(t, google, baseSettings(google)), google, "alice").account
	requireAccount(t, account)
	other := newIdP(t)
	bad := withStateFields(t, account, func(fields map[string]any) { fields[refreshIDToken] = "malformed" })
	for _, tc := range []struct {
		name     string
		issuer   *oidctest.IdP
		client   string
		account  *pluginv1.AuthenticateResponse
		wantHint bool
	}{
		{"matching schemeless issuer", google, google.ClientID, account, true},
		{"issuer changed", other, google.ClientID, account, false},
		{"client changed", google, "new-client", account, false},
		{"unreadable ID token", google, google.ClientID, bad, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseSettings(tc.issuer)
			cfg.connection["provider_logout"] = true
			cfg.connection["client_id"] = tc.client
			p := newGoogleProvider(t, google, cfg)
			requireLogoutHint(t, p, tc.account, tc.wantHint)
		})
	}
}

// The binding of a stored grant to its client ID holds for every issuer: the
// old client's refresh token is not presented under a new client ID, its ID
// token is not sent as a logout hint, and the log names the setting.
func TestClientChangeAtAnotherIssuerStopsUsingTheOldGrant(t *testing.T) {
	idp := newIdP(t)
	oldClient := baseSettings(idp)
	account := signIn(t, newProvider(t, oldClient), idp, "alice").account
	requireAccount(t, account)

	// The operator registers a new client at the same provider.
	oldID := idp.ClientID
	idp.Set(func(idp *oidctest.IdP) { idp.ClientID = "silo-new" })
	cfg := baseSettings(idp)
	cfg.connection["provider_logout"] = true
	var logs bytes.Buffer
	p := newProviderWithLog(t, cfg, &logs)
	tokens, discovery := tokenCount(idp), discoveryCount(idp)
	resp := checkAccount(t, p, account)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	if tokenCount(idp) != tokens {
		t.Error("the old client's refresh token was presented for the new client")
	}
	if discoveryCount(idp) != discovery {
		t.Error("the check contacted the provider before deciding that the grant belongs to another client")
	}
	if state := resp.GetAccount().GetRefreshState(); state != nil {
		t.Errorf("refresh_state has %d fields, want none", len(state.GetFields()))
	}
	if log := logs.String(); !strings.Contains(log, "Client ID") || strings.Contains(log, storedRefreshToken(account)) {
		t.Errorf("the log should name the Client ID setting and hold no token: %q", log)
	}
	requireLogoutHint(t, p, account, false)

	// Nothing was dropped, so putting the client ID back resumes the checks.
	idp.Set(func(idp *oidctest.IdP) { idp.ClientID = oldID })
	requireStatus(t, checkAccount(t, newProvider(t, oldClient), account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
}

// A state whose sub differs from the sub of its stored ID token names two
// people. It is not redeemed.
func TestCheckAccountRefusesAStateWhoseSubjectsDisagree(t *testing.T) {
	idp := newIdP(t)
	var logs bytes.Buffer
	p := newProviderWithLog(t, baseSettings(idp), &logs)
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	mixed := withStateFields(t, account, func(fields map[string]any) { fields[refreshSubject] = "bob-sub" })
	tokens := tokenCount(idp)
	resp := checkAccount(t, p, mixed)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	if tokenCount(idp) != tokens {
		t.Error("a state whose sub and stored ID token disagree was redeemed")
	}
	if log := logs.String(); !strings.Contains(log, "name different subjects") || strings.Contains(log, "alice-sub") || strings.Contains(log, "bob-sub") {
		t.Errorf("the log should say why the check was skipped and name neither subject: %q", log)
	}
}

// The warning for an unused grant names the setting that differs and what
// brings the re-check back, and repeats nothing from the token.
func TestGrantMismatchNamesTheSettingAndTheRemedy(t *testing.T) {
	stored := map[string]any{"iss": "https://idp.example", "aud": "silo", "sub": "alice-sub"}
	google := map[string]any{"iss": "accounts.google.com", "aud": "silo", "sub": "alice-sub"}
	for _, tt := range []struct {
		name   string
		cfg    Config
		claims map[string]any
		want   []string
		absent string
	}{
		// A sign-in at the new issuer is keyed by that issuer, so it does
		// not bring the old account's check back.
		{"issuer changed", Config{Issuer: "https://other.example", ClientID: "silo", RequestOfflineAccess: true}, stored,
			[]string{"Issuer URL", "the setting is restored", "different account key"}, "signs in again"},
		{"ambiguous legacy grant", Config{Issuer: "https://idp.example", ClientID: "silo", RequestOfflineAccess: true},
			map[string]any{"iss": "https://idp.example", "aud": []any{"silo", "second"}, "sub": "alice-sub"},
			[]string{"unique Client ID", "signs in again"}, "setting is restored"},
		{"client changed", Config{Issuer: "https://idp.example", ClientID: "silo-new", RequestOfflineAccess: true}, stored,
			[]string{"Client ID", "the setting is restored or the person signs in again"}, "consent"},
		// With offline access off, a sign-in stores no refresh token.
		{"client changed with offline access off", Config{Issuer: "https://idp.example", ClientID: "silo-new"}, stored,
			[]string{"Client ID", "the setting is restored or Request offline access is turned on and the person signs in again"}, "consent"},
		{"no readable ID token", Config{Issuer: "https://idp.example", ClientID: "silo", RequestOfflineAccess: true}, nil,
			[]string{"missing or unreadable", "checked again after the person signs in again"}, "the setting is restored"},
		{"no readable ID token with offline access off", Config{Issuer: "https://idp.example", ClientID: "silo"}, nil,
			[]string{"checked again after Request offline access is turned on and the person signs in again"}, "the setting is restored"},
		{"ID token without iss", Config{Issuer: "https://idp.example", ClientID: "silo", RequestOfflineAccess: true},
			map[string]any{"aud": "silo", "sub": "alice-sub"}, []string{"missing or unreadable"}, "Issuer URL"},
		{"ID token without sub", Config{Issuer: "https://idp.example", ClientID: "silo", RequestOfflineAccess: true},
			map[string]any{"iss": "https://idp.example", "aud": "silo"}, []string{"missing or unreadable"}, "Client ID"},
		{"Google with offline access", Config{Issuer: oidc.GoogleIssuer, ClientID: "silo-new", RequestOfflineAccess: true}, google,
			[]string{"Client ID", "signs in again with consent (set Prompt to Always ask for consent (consent) until then)"}, "Issuer URL"},
		{"Google with Prompt on consent", Config{Issuer: oidc.GoogleIssuer, ClientID: "silo-new", RequestOfflineAccess: true, Prompt: "consent"}, google,
			[]string{"Client ID", "the setting is restored or the person signs in again"}, "set Prompt"},
		// Prompt is read by value, so consent among several values counts.
		{"Google with consent among several Prompt values",
			Config{Issuer: oidc.GoogleIssuer, ClientID: "silo-new", RequestOfflineAccess: true, Prompt: "select_account consent"}, google,
			[]string{"the setting is restored or the person signs in again"}, "set Prompt"},
		{"Google with offline access off", Config{Issuer: oidc.GoogleIssuer, ClientID: "silo-new"}, google,
			[]string{"Request offline access is turned on and the person signs in again with consent"}, "Issuer URL"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.cfg.grantMismatch(tt.claims, oidc.LegacyClientID(tt.claims))
			for _, want := range tt.want {
				if !strings.Contains(got, want) {
					t.Errorf("message lacks %q: %q", want, got)
				}
			}
			if strings.Contains(got, tt.absent) || strings.Contains(got, "alice-sub") || strings.Contains(got, "idp.example") {
				t.Errorf("message has text it should not: %q", got)
			}
		})
	}
}

// The warning for an unused grant reaches the log without the refresh token,
// the ID token, the subject or the stored token's issuer.
func TestGrantMismatchWarningHoldsNoTokenValue(t *testing.T) {
	old := newIdP(t)
	account := signIn(t, newProvider(t, baseSettings(old)), old, "alice").account
	requireAccount(t, account)
	idp := newIdP(t)
	var logs bytes.Buffer
	p := newProviderWithLog(t, baseSettings(idp), &logs)
	requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	log := logs.String()
	if !strings.Contains(log, "Issuer URL") {
		t.Errorf("the log does not name the Issuer URL setting: %q", log)
	}
	idToken := account.GetRefreshState().GetFields()[refreshIDToken].GetStringValue()
	for name, secret := range map[string]string{
		"refresh token": storedRefreshToken(account), "ID token": idToken, "subject": "alice-sub",
		"stored issuer": strings.TrimPrefix(old.Issuer, "https://"),
	} {
		if secret == "" || strings.Contains(log, secret) {
			t.Errorf("the log holds the %s: %q", name, log)
		}
	}
}

func requireLogoutHint(t *testing.T, p *Provider, account *pluginv1.AuthenticateResponse, want bool) {
	t.Helper()
	logout, err := p.EndSessionUrl(t.Context(), &pluginv1.AuthEndSessionUrlRequest{
		ExternalSubject: account.GetExternalSubject(), RefreshState: account.GetRefreshState(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if logout.GetUrl() == "" {
		t.Fatal("no logout URL, so the test cannot show whether the hint is withheld")
	}
	query := mustQuery(t, logout.GetUrl())
	if want {
		if got := query.Get("id_token_hint"); got == "" || got != account.GetRefreshState().GetFields()[refreshIDToken].GetStringValue() {
			t.Error("the matching client's logout hint was not preserved")
		}
	} else if query.Has("id_token_hint") {
		t.Error("the logout URL included an ID token without a matching issuer and client")
	}
}

func requireGrantWithheld(t *testing.T, p *Provider, idp *oidctest.IdP, account *pluginv1.AuthenticateResponse) {
	t.Helper()
	tokens, discovery := tokenCount(idp), discoveryCount(idp)
	requireStatus(t, checkAccount(t, p, account), statusUnsupported)
	if tokenCount(idp) != tokens || discoveryCount(idp) != discovery {
		t.Error("the check contacted the provider without establishing the grant's client")
	}
	requireLogoutHint(t, p, account, false)
}

// Even without azp, listing another audience must not let that client use
// the refresh token or logout hint. The original client can use both.
func TestSecondAudienceUsesNeitherTheGrantNorTheLogoutHint(t *testing.T) {
	const other = "second-audience"
	for _, tt := range []struct {
		name     string
		idp      func(*testing.T) *oidctest.IdP
		provider func(*testing.T, *oidctest.IdP, settings) *Provider
	}{
		{"another issuer", func(t *testing.T) *oidctest.IdP { return newIdP(t) },
			func(t *testing.T, _ *oidctest.IdP, cfg settings) *Provider { return newProvider(t, cfg) }},
		{"Google", googleIdP, newGoogleProvider},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := tt.idp(t)
			idp.Set(func(idp *oidctest.IdP) {
				idp.RotateRefreshTokens = !idp.Google
				idp.MutateIDToken = func(claims map[string]any) {
					claims["aud"] = []string{other, idp.ClientID}
				}
			})
			cfg := baseSettings(idp)
			cfg.connection["provider_logout"] = true
			original := tt.provider(t, idp, cfg)
			cfg.connection["client_id"] = other
			second := tt.provider(t, idp, cfg)
			account := signIn(t, original, idp, "alice").account
			requireAccount(t, account)
			if storedRefreshToken(account) == "" {
				t.Fatal("the sign-in kept no refresh token")
			}
			requireGrantWithheld(t, second, idp, account)

			// A legacy state without azp or a stored client ID is ambiguous
			// even under the original client, regardless of audience order.
			legacy := withStateFields(t, account, func(fields map[string]any) { delete(fields, refreshClientID) })
			requireGrantWithheld(t, original, idp, legacy)
			requireGrantWithheld(t, second, idp, legacy)

			checked := checkAccount(t, original, account)
			requireStatus(t, checked, statusActive)
			if !idp.Google {
				requireRotated(t, account, checked)
			}
			requireGrantWithheld(t, second, idp, checked.GetAccount())

			// The ID token can outlive the refresh token, or be stored on
			// its own from the start when offline access is off.
			idp.Revoke()
			cleared := checkAccount(t, original, checked.GetAccount())
			requireStatus(t, cleared, statusUnsupported)
			cfg.connection["client_id"], cfg.connection["request_offline_access"] = idp.ClientID, false
			online := signIn(t, tt.provider(t, idp, cfg), idp, "bob").account
			requireAccount(t, online)
			for _, hint := range []*pluginv1.AuthenticateResponse{cleared.GetAccount(), online} {
				if storedRefreshToken(hint) != "" {
					t.Fatal("expected only the ID token to remain")
				}
				requireLogoutHint(t, second, hint, false)
			}
			for _, state := range []*pluginv1.AuthenticateResponse{account, checked.GetAccount(), cleared.GetAccount(), online} {
				if state.GetRefreshState().GetFields()[refreshClientID].GetStringValue() != idp.ClientID {
					t.Error("the stored client ID does not identify the original client")
				}
				requireLogoutHint(t, original, state, true)
			}
		})
	}
}

// Older states can be upgraded when their ID token identifies one client.
// The saved client ID must never override the ID token's audience or azp.
func TestLegacyGrantClient(t *testing.T) {
	idp := newIdP(t)
	const other = "second-audience"
	cfg := baseSettings(idp)
	cfg.connection["provider_logout"] = true
	original := newProvider(t, cfg)
	cfg.connection["client_id"] = other
	second := newProvider(t, cfg)
	for _, tt := range []struct {
		name string
		aud  any
		azp  bool
	}{
		{"single audience", idp.ClientID, false},
		{"duplicate audience", []string{idp.ClientID, idp.ClientID}, false},
		{"authorized party", []string{other, idp.ClientID}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp.Set(func(idp *oidctest.IdP) {
				idp.RotateRefreshTokens = true
				idp.MutateIDToken = func(claims map[string]any) {
					claims["aud"] = tt.aud
					if tt.azp {
						claims["azp"] = idp.ClientID
					}
				}
			})
			account := signIn(t, original, idp, "alice").account
			requireAccount(t, account)
			requireGrantWithheld(t, second, idp, account)
			mixed := withStateFields(t, account, func(fields map[string]any) { fields[refreshClientID] = other })
			requireGrantWithheld(t, second, idp, mixed)
			legacy := withStateFields(t, account, func(fields map[string]any) { delete(fields, refreshClientID) })
			requireGrantWithheld(t, second, idp, legacy)
			requireLogoutHint(t, original, legacy, true)
			checked := checkAccount(t, original, legacy)
			requireStatus(t, checked, statusActive)
			requireRotated(t, legacy, checked)
			if checked.GetAccount().GetRefreshState().GetFields()[refreshClientID].GetStringValue() != idp.ClientID {
				t.Error("the successful check did not record the client ID")
			}
		})
	}
}

// A state with no subject at all, in its own field or in a stored ID token,
// is answered without a log line and without a request, as before the grant
// binding.
func TestCheckAccountWithoutAnySubjectAnswersSilently(t *testing.T) {
	idp := newIdP(t)
	var logs bytes.Buffer
	p := newProviderWithLog(t, baseSettings(idp), &logs)
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	bare := withStateFields(t, account, func(fields map[string]any) {
		delete(fields, refreshSubject)
		delete(fields, refreshIDToken)
	})
	logs.Reset()
	tokens := tokenCount(idp)
	resp := checkAccount(t, p, bare)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	if tokenCount(idp) != tokens {
		t.Error("a state with no subject was redeemed")
	}
	if logs.Len() != 0 || resp.GetAccount().GetRefreshState() != nil {
		t.Errorf("a state with no subject at all should be answered without a log line and without a state: %q", logs.String())
	}
}

// A state that names its subject but has lost its ID token is not a subject
// disagreement: the log names the unreadable token.
func TestCheckAccountWithoutStoredIDTokenIsNotASubjectDisagreement(t *testing.T) {
	idp := newIdP(t)
	var logs bytes.Buffer
	p := newProviderWithLog(t, baseSettings(idp), &logs)
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	noToken := withStateFields(t, account, func(fields map[string]any) { delete(fields, refreshIDToken) })
	logs.Reset()
	tokens := tokenCount(idp)
	requireStatus(t, checkAccount(t, p, noToken), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	if tokenCount(idp) != tokens {
		t.Error("a state without its ID token was redeemed")
	}
	if log := logs.String(); !strings.Contains(log, "missing or unreadable") || strings.Contains(log, "different subjects") {
		t.Errorf("the log should name the unreadable ID token, not a subject disagreement: %q", log)
	}
}
