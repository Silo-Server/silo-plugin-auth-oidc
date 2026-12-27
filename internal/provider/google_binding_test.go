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

func TestGoogleCheckRequiresOriginalClient(t *testing.T) {
	google := googleIdP(t)
	const other = "second-audience"
	google.Set(func(idp *oidctest.IdP) {
		idp.MutateIDToken = func(claims map[string]any) {
			claims["aud"] = []string{idp.ClientID, other}
			claims["azp"] = idp.ClientID
		}
	})
	original := baseSettings(google)
	original.connection["trusted_audiences"] = other
	p := newGoogleProvider(t, google, original)
	account := signIn(t, p, google, "alice").account
	requireAccount(t, account)
	tokens := tokenCount(google)
	cfg := baseSettings(google)
	cfg.connection["client_id"] = other
	cfg.connection["trusted_audiences"] = google.ClientID
	resp := checkAccount(t, newGoogleProvider(t, google, cfg), account)
	if tokenCount(google) != tokens {
		t.Error("a second audience redeemed a token issued to the original authorized party")
	}
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	if !proto.Equal(resp.GetAccount().GetRefreshState(), account.GetRefreshState()) {
		t.Error("the original client's refresh state was not preserved")
	}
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

func TestMultiAudienceRequiresTrustAndOwner(t *testing.T) {
	idp := googleIdP(t)
	cfg := baseSettings(idp)
	cfg.connection["trusted_audiences"] = "project\nsecond"
	cfg.connection["prompt"] = "consent"
	p := newGoogleProvider(t, idp, cfg)
	for _, tc := range []struct {
		name, reason string
		aud          []any
		azp          string
	}{
		{"untrusted extra", "untrusted", []any{idp.ClientID, "project", "other"}, idp.ClientID},
		{"case sensitive", "untrusted", []any{idp.ClientID, "Project"}, idp.ClientID},
		{"missing owner", "azp", []any{idp.ClientID, "project"}, ""},
		{"absent client", "aud", []any{"project", "second"}, idp.ClientID},
		{"mixed types", "aud", []any{idp.ClientID, 42}, idp.ClientID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp.Set(func(idp *oidctest.IdP) {
				idp.MutateIDToken = func(c map[string]any) {
					c["aud"] = tc.aud
					if tc.azp != "" {
						c["azp"] = tc.azp
					}
				}
			})
			requireDenial(t, signIn(t, p, idp, "alice").account, pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, tc.reason)
		})
	}
	idp.Set(func(idp *oidctest.IdP) {
		idp.MutateIDToken = func(c map[string]any) {
			c["aud"], c["azp"] = []string{"project", idp.ClientID, "second"}, idp.ClientID
		}
	})
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	strict := newGoogleProvider(t, idp, baseSettings(idp))
	requireDenial(t, signIn(t, strict, idp, "bob").account, pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, "untrusted")
	before := tokenCount(idp)
	requireStatus(t, checkAccount(t, strict, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	if tokenCount(idp) != before {
		t.Error("redeemed the grant after trust was removed")
	}
}

func TestAmbiguousLegacyGrantIsNeverUsed(t *testing.T) {
	idp := googleIdP(t)
	cfg := baseSettings(idp)
	cfg.connection["provider_logout"] = true
	cfg.connection["trusted_audiences"] = "project"
	p := newGoogleProvider(t, idp, cfg)
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	// Simulate a state saved before multiple audiences required an azp.
	legacy := idp.Sign(map[string]any{"iss": idp.Issuer, "sub": "alice-sub", "aud": []string{idp.ClientID, "project"}})
	account = withStateFields(t, account, func(fields map[string]any) { fields[refreshIDToken] = legacy })
	before := tokenCount(idp)
	requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	logout, err := p.EndSessionUrl(t.Context(), &pluginv1.AuthEndSessionUrlRequest{RefreshState: account.GetRefreshState()})
	if err != nil {
		t.Fatal(err)
	}
	if tokenCount(idp) != before || logout.GetUrl() == "" || mustQuery(t, logout.GetUrl()).Has("id_token_hint") {
		t.Error("expected no redemption and a logout URL without an ID token hint")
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
			resp, err := p.EndSessionUrl(t.Context(), &pluginv1.AuthEndSessionUrlRequest{
				ExternalSubject: tc.account.GetExternalSubject(),
				RefreshState:    tc.account.GetRefreshState(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if resp.GetUrl() == "" {
				t.Fatal("no logout URL, so the row cannot show whether the hint is withheld")
			}
			query := mustQuery(t, resp.GetUrl())
			if tc.wantHint {
				if got := query.Get("id_token_hint"); got == "" || got != tc.account.GetRefreshState().GetFields()[refreshIDToken].GetStringValue() {
					t.Error("the matching client's logout hint was not preserved")
				}
			} else if query.Has("id_token_hint") {
				t.Error("the logout URL included an ID token without a matching issuer and client")
			}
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
	logout, err := p.EndSessionUrl(t.Context(), &pluginv1.AuthEndSessionUrlRequest{
		ExternalSubject: account.GetExternalSubject(), RefreshState: account.GetRefreshState(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if logout.GetUrl() == "" {
		t.Fatal("no logout URL")
	}
	if mustQuery(t, logout.GetUrl()).Has("id_token_hint") {
		t.Error("the logout URL carries the old client's ID token")
	}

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
	const (
		v1          = "https://sts.windows.net/tenant-1/"
		v2          = "https://login.microsoftonline.com/tenant-1/v2.0"
		otherTenant = "https://login.microsoftonline.com/tenant-2/v2.0"
	)
	entra := map[string]any{"iss": v1, "aud": "silo", "sub": "pairwise", "tid": "tenant-1", "oid": "object-1"}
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
			[]string{"Issuer URL", "the setting is restored", "gets another account key"}, "signs in again"},
		// Entra's key is tid plus oid, whichever form the issuer is written in.
		{"Entra issuer written in another form", Config{Issuer: v2, ClientID: "silo", RequestOfflineAccess: true, SubjectMode: SubjectAuto}, entra,
			[]string{"Issuer URL", "the setting is restored or the person signs in again"}, "another account key"},
		{"Entra issuer written in another form with offline access off", Config{Issuer: v2, ClientID: "silo", SubjectMode: SubjectAuto}, entra,
			[]string{"the setting is restored or Request offline access is turned on and the person signs in again"}, "another account key"},
		// Another tenant has other tid and oid values, so the key changes.
		{"Entra issuer of another tenant", Config{Issuer: otherTenant, ClientID: "silo", RequestOfflineAccess: true, SubjectMode: SubjectAuto}, entra,
			[]string{"Issuer URL", "the setting is restored", "gets another account key"}, "signs in again"},
		// The stored token gives no key under the Account key setting, so a
		// sign-in cannot be said to keep it.
		{"issuer changed and the stored token has no tid or oid",
			Config{Issuer: "https://other.example", ClientID: "silo", RequestOfflineAccess: true, SubjectMode: SubjectEntra}, stored,
			[]string{"gets another account key"}, "signs in again"},
		// A sign-in at Entra is keyed by tid and oid, which the stored token
		// of another provider does not have.
		{"moved from another provider to Entra", Config{Issuer: v2, ClientID: "silo", RequestOfflineAccess: true, SubjectMode: SubjectAuto}, stored,
			[]string{"gets another account key"}, "signs in again"},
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
			got := tt.cfg.grantMismatch(tt.claims)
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

// A stored ID token that lists the configured client among its audiences but
// names another client as its authorized party belongs to that other client.
// Its refresh token is not redeemed and it is not sent as a logout hint, at
// Google's issuer or any other.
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
				idp.MutateIDToken = func(claims map[string]any) {
					claims["aud"] = []string{idp.ClientID, other}
					claims["azp"] = idp.ClientID
				}
			})
			original := baseSettings(idp)
			original.connection["trusted_audiences"] = other
			account := signIn(t, tt.provider(t, idp, original), idp, "alice").account
			requireAccount(t, account)
			if storedRefreshToken(account) == "" {
				t.Fatal("the sign-in kept no refresh token")
			}
			cfg := baseSettings(idp)
			cfg.connection["client_id"] = other
			cfg.connection["trusted_audiences"] = idp.ClientID
			cfg.connection["provider_logout"] = true
			p := tt.provider(t, idp, cfg)
			tokens := tokenCount(idp)
			requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
			if tokenCount(idp) != tokens {
				t.Error("a second audience redeemed a token issued to the original authorized party")
			}
			logout, err := p.EndSessionUrl(t.Context(), &pluginv1.AuthEndSessionUrlRequest{
				ExternalSubject: account.GetExternalSubject(), RefreshState: account.GetRefreshState(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if logout.GetUrl() == "" {
				t.Fatal("no logout URL, so the test cannot show whether the hint is withheld")
			}
			if mustQuery(t, logout.GetUrl()).Has("id_token_hint") {
				t.Error("the logout URL carries an ID token issued to another authorized party")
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
