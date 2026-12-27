package provider

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidc"
	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

// googleIdP starts a test provider in Google's mode.
func googleIdP(t *testing.T) *oidctest.IdP {
	t.Helper()
	idp := newIdP(t)
	idp.Set(func(idp *oidctest.IdP) { idp.Google = true })
	return idp
}

// newGoogleProvider is newProvider treating idp's issuer as Google's.
func newGoogleProvider(t *testing.T, idp *oidctest.IdP, cfg settings) *Provider {
	t.Helper()
	p := googleProvider(idp)
	if err := p.Configure(context.Background(), cfg.entries(t)); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	return p
}

// googleProvider is an unconfigured provider treating idp's issuer as
// Google's.
func googleProvider(idp *oidctest.IdP) *Provider {
	p := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	p.googleIssuer = idp.Issuer
	return p
}

// signInWith is signIn with the host's InitAuthorize fields (linking,
// prompt) set by req.
func signInWith(t *testing.T, p *Provider, idp *oidctest.IdP, login string, req *pluginv1.InitAuthorizeRequest) signInResult {
	t.Helper()
	req.RedirectUri, req.State = testRedirect, "host-state-"+login
	init, err := p.InitAuthorize(context.Background(), req)
	if err != nil {
		t.Fatalf("InitAuthorize: %v", err)
	}
	code, state, err := idp.Login(init.GetAuthorizeUrl(), login)
	if err != nil {
		t.Fatalf("login at IdP: %v", err)
	}
	account, err := p.ExchangeCode(context.Background(), &pluginv1.ExchangeCodeRequest{
		Code: code, State: state, RedirectUri: testRedirect, ProviderState: init.GetProviderState(),
	})
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	return signInResult{init: init, account: account}
}

func storedRefreshToken(account *pluginv1.AuthenticateResponse) string {
	return account.GetRefreshState().GetFields()[refreshToken].GetStringValue()
}

func TestGoogleMethodOnlyForGooglesExactIssuer(t *testing.T) {
	tests := []struct {
		name       string
		issuer     string
		offline    bool
		wantGoogle bool
	}{
		{"Google with offline access", "https://accounts.google.com", true, true},
		{"Google without offline access", "https://accounts.google.com", false, false},
		{"Google's issuer with a trailing slash", "https://accounts.google.com/", true, false},
		{"another issuer", "https://kc.example/realms/silo", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := ParseConfig(settings{connection: map[string]any{
				"issuer_url": tt.issuer, "request_offline_access": tt.offline,
				// A scope typed into Scopes is dropped too with Google's method.
				"scopes": "openid email offline_access",
			}}.entries(t))
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.googleOffline(); got != tt.wantGoogle {
				t.Errorf("googleOffline = %v, want %v", got, tt.wantGoogle)
			}
			if got := slices.Contains(cfg.RequestedScopes(), "offline_access"); got == tt.wantGoogle {
				t.Errorf("RequestedScopes = %v; offline_access must be sent exactly when Google's method is not used", cfg.RequestedScopes())
			}
		})
	}
}

func TestKeepRefreshTokenByMethod(t *testing.T) {
	// Google grants no offline_access scope; its answer names the granted
	// email and profile scopes by URL.
	token := &oidc.TokenResponse{RefreshToken: "rt",
		Scope: "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile"}
	google := Config{Issuer: oidc.GoogleIssuer, RequestOfflineAccess: true}
	if !keepRefreshToken(google, token) {
		t.Error("Google's method refused a refresh token Google returned")
	}
	scope := Config{Issuer: "https://kc.example/realms/silo", RequestOfflineAccess: true}
	if keepRefreshToken(scope, token) {
		t.Error("the scope method kept a refresh token without offline_access granted")
	}
	// With Request offline access off nothing is kept, not even a token
	// with offline_access granted (typed into Scopes) or one from Google.
	granted := &oidc.TokenResponse{RefreshToken: "rt", Scope: "openid offline_access"}
	if keepRefreshToken(Config{Issuer: "https://kc.example/realms/silo"}, granted) {
		t.Error("a refresh token with offline_access granted was kept with Request offline access off")
	}
	if keepRefreshToken(Config{Issuer: oidc.GoogleIssuer}, token) {
		t.Error("a Google refresh token was kept with Request offline access off")
	}
}

func TestGoogleSignInKeepsRefreshTokenAndChecks(t *testing.T) {
	idp := googleIdP(t)
	p := newGoogleProvider(t, idp, baseSettings(idp))
	result := signIn(t, p, idp, "alice")
	requireAccount(t, result.account)

	query := mustQuery(t, result.init.GetAuthorizeUrl())
	if query.Get("access_type") != "offline" {
		t.Errorf("access_type = %q, want offline", query.Get("access_type"))
	}
	if slices.Contains(strings.Fields(query.Get("scope")), "offline_access") {
		t.Errorf("scope %q carries offline_access, which Google does not list", query.Get("scope"))
	}
	if query.Has("prompt") || query.Has("claims") {
		t.Error("an ordinary sign-in requested a prompt or additional claims")
	}
	refresh := storedRefreshToken(result.account)
	if refresh == "" {
		t.Fatal("the refresh token Google returned was not kept")
	}

	// The test provider's refresh answer carries an ID token and no refresh
	// token; Google's may carry an ID token.
	resp := checkAccount(t, p, result.account)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	if got := storedRefreshToken(resp.GetAccount()); got != refresh {
		t.Error("the refresh token changed after a refresh that returned none")
	}
	if resp.GetAccount().GetExternalSubject() != result.account.GetExternalSubject() {
		t.Errorf("external subject = %q, want %q", resp.GetAccount().GetExternalSubject(), result.account.GetExternalSubject())
	}
	// And again with the state the check handed back: the token stays valid.
	requireStatus(t, checkAccount(t, p, resp.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
}

// Turning Request offline access off stops new refresh tokens, but a stored
// one is redeemed until the person's next sign-in, so Google's rules for it
// hold until then.
func TestGoogleOfflineAccessTurnedOff(t *testing.T) {
	idp := googleIdP(t)
	cfg := withLifetime(baseSettings(idp), "180d")
	account := signIn(t, newGoogleProvider(t, idp, cfg), idp, "alice").account
	requireAccount(t, account)
	cfg.connection["request_offline_access"] = false
	p := newGoogleProvider(t, idp, cfg)

	t.Run("a refresh restarts the lifetime", func(t *testing.T) {
		resp := checkAccount(t, p, withStateFields(t, account, issuedAgo(170*day)))
		requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
		issued := unixField(resp.GetAccount().GetRefreshState().GetFields()[refreshIssuedAt])
		if time.Since(issued) > time.Minute {
			t.Errorf("refresh_issued_at = %v after a successful refresh, want about now", issued)
		}
	})
	t.Run("another client does not present the token", func(t *testing.T) {
		cfg := withLifetime(baseSettings(idp), "180d")
		cfg.connection["request_offline_access"], cfg.connection["client_id"] = false, "silo-new"
		tokens := tokenCount(idp)
		requireStatus(t, checkAccount(t, newGoogleProvider(t, idp, cfg), account),
			pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
		if tokenCount(idp) != tokens {
			t.Error("the old client's refresh token was presented for the new client")
		}
	})
	t.Run("the next sign-in asks for no refresh token and drops the stored one", func(t *testing.T) {
		result := signIn(t, p, idp, "alice")
		requireAccount(t, result.account)
		if query := mustQuery(t, result.init.GetAuthorizeUrl()); query.Has("access_type") {
			t.Errorf("sent access_type=%q", query.Get("access_type"))
		}
		requireStateKeys(t, result.account.GetRefreshState(), refreshIDToken, refreshSubject, refreshClientID)
	})
	t.Run("a refusal after a lost answer is a revocation", func(t *testing.T) {
		idp.Revoke()
		lost := withStateFields(t, account, func(fields map[string]any) { fields[refreshUncertain] = true })
		requireStatus(t, checkAccount(t, p, lost), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
	})
}

func TestGoogleSignInWithoutRefreshTokenKeepsStoredState(t *testing.T) {
	idp := googleIdP(t)
	p := newGoogleProvider(t, idp, baseSettings(idp))
	first := signIn(t, p, idp, "alice").account
	requireAccount(t, first)
	if storedRefreshToken(first) == "" {
		t.Fatal("the consent sign-in kept no refresh token")
	}

	// alice has consented, so Google returns no refresh token now.
	second := signIn(t, p, idp, "alice")
	requireAccount(t, second.account)
	if mustQuery(t, second.init.GetAuthorizeUrl()).Has("prompt") || second.account.GetRefreshState() != nil {
		t.Fatal("an ordinary repeat sign-in forced consent or replaced the stored grant")
	}
	requireStatus(t, checkAccount(t, p, first), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
}

func TestGoogleExplicitConsentDoesNotKeepStaleToken(t *testing.T) {
	idp := googleIdP(t)
	cfg := baseSettings(idp)
	p := newGoogleProvider(t, idp, cfg)
	first := signIn(t, p, idp, "alice").account
	requireAccount(t, first)
	idp.Revoke()
	idp.Set(func(idp *oidctest.IdP) { idp.OmitRefreshToken = true })
	cfg.connection["prompt"] = "consent"
	p = newGoogleProvider(t, idp, cfg)
	next := signIn(t, p, idp, "alice").account
	requireAccount(t, next)
	requireStateKeys(t, next.GetRefreshState(), refreshIDToken, refreshSubject, refreshClientID)
	requireStatus(t, checkAccount(t, p, next), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
}

func TestGooglePrompt(t *testing.T) {
	for _, tt := range []struct {
		name, prompt, configured string
		linking, offline         bool
		want                     string
		wantErr                  bool
	}{
		{"ordinary", "", "", false, true, "", false},
		{"link", "", "", true, true, "select_account consent", false},
		{"host login at link", "login", "", true, true, "select_account consent", false},
		{"link without offline access", "login", "", true, false, "select_account", false},
		{"link without offline access or a host prompt", "", "", true, false, "select_account", false},
		{"switch drops consent without offline access", "select_account", "consent", false, false, "select_account", false},
		{"explicit login", "login", "", false, true, "select_account", false},
		{"configured consent", "consent", "consent", false, true, "consent", false},
		{"consent survives switch", "select_account", "consent", false, true, "select_account consent", false},
		{"switch overrides login", "select_account", "login", false, true, "select_account", false},
		{"consent once", "login consent", "consent", true, true, "select_account consent", false},
		{"silent", "none", "consent", false, true, "none", false},
		{"silent linking", "none", "consent", true, true, "", true},
		{"unknown Google prompt", "create", "", false, true, "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{Issuer: oidc.GoogleIssuer, Prompt: tt.configured, RequestOfflineAccess: tt.offline}
			got, err := cfg.googlePrompt(tt.prompt, tt.linking)
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Errorf("prompt=%q error=%v, want %q error=%v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestGoogleConsentPrompts(t *testing.T) {
	t.Run("a relink after an unlink asks for consent and gets a refresh token", func(t *testing.T) {
		// Unlinking deletes Silo's stored state, but alice's grant at Google
		// remains, so only a sign-in with consent brings a token. Silo
		// refuses a linking sign-in for an identity the account still
		// holds, so this covers only an unlinked account.
		idp := googleIdP(t)
		p := newGoogleProvider(t, idp, baseSettings(idp))
		requireAccount(t, signIn(t, p, idp, "alice").account)
		linked := signInWith(t, p, idp, "alice", &pluginv1.InitAuthorizeRequest{Linking: true, Prompt: "login"})
		requireAccount(t, linked.account)
		query := mustQuery(t, linked.init.GetAuthorizeUrl())
		if got := query.Get("prompt"); got != "select_account consent" {
			t.Errorf("linking prompt = %q, want select_account consent", got)
		}
		if storedRefreshToken(linked.account) == "" {
			t.Fatal("the linking sign-in kept no refresh token")
		}
		requireStatus(t, checkAccount(t, p, linked.account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	})
	t.Run("Prompt consent survives the host's prompt", func(t *testing.T) {
		idp := googleIdP(t)
		cfg := baseSettings(idp)
		cfg.connection["prompt"] = "consent"
		p := newGoogleProvider(t, idp, cfg)
		requireAccount(t, signIn(t, p, idp, "alice").account)
		switched := signInWith(t, p, idp, "alice", &pluginv1.InitAuthorizeRequest{Prompt: "select_account"})
		requireAccount(t, switched.account)
		if got := mustQuery(t, switched.init.GetAuthorizeUrl()).Get("prompt"); got != "select_account consent" {
			t.Errorf("prompt = %q, want %q", got, "select_account consent")
		}
		if storedRefreshToken(switched.account) == "" {
			t.Fatal("a sign-in with consent kept no refresh token")
		}
	})
	t.Run("other issuers keep the host's prompt and get no access_type", func(t *testing.T) {
		idp := newIdP(t)
		cfg := baseSettings(idp)
		cfg.connection["prompt"] = "consent"
		p := newProvider(t, cfg)
		result := signInWith(t, p, idp, "alice", &pluginv1.InitAuthorizeRequest{Linking: true, Prompt: "login"})
		requireAccount(t, result.account)
		query := mustQuery(t, result.init.GetAuthorizeUrl())
		if query.Get("prompt") != "login" || query.Has("access_type") {
			t.Errorf("prompt = %q, access_type = %q; want login and none", query.Get("prompt"), query.Get("access_type"))
		}
	})
}

// Google cannot be asked to make a signed-in person log in again, so a link
// and the login prompt ask for its account picker and nothing else. An
// existing Google session, which is what Google then reuses, must complete the
// sign-in.
func TestGoogleLinkAndLoginAskForTheAccountPicker(t *testing.T) {
	for _, offline := range []bool{false, true} {
		t.Run(fmt.Sprintf("offline access %v", offline), func(t *testing.T) {
			idp := googleIdP(t)
			cfg := baseSettings(idp)
			cfg.connection["request_offline_access"] = offline
			p := newGoogleProvider(t, idp, cfg)
			// The session at Google is an hour old, and Google says so.
			idp.Set(func(idp *oidctest.IdP) {
				idp.MutateIDToken = func(claims map[string]any) { claims["auth_time"] = time.Now().Add(-time.Hour).Unix() }
			})
			// With offline access on, a link also asks for consent, and the
			// state remembers that it did.
			picker := func(t *testing.T, result signInResult, consent bool) {
				t.Helper()
				requireAccount(t, result.account)
				wantPrompt, wantFields, wantAccess := "select_account", 4, ""
				if consent {
					wantPrompt, wantFields = "select_account consent", 5
				}
				if offline {
					wantAccess = "offline"
				}
				query := mustQuery(t, result.init.GetAuthorizeUrl())
				if query.Get("prompt") != wantPrompt || query.Has("claims") || query.Get("access_type") != wantAccess {
					t.Errorf("prompt = %q, claims = %q, access_type = %q; want prompt %q, no claims and access_type %q",
						query.Get("prompt"), query.Get("claims"), query.Get("access_type"), wantPrompt, wantAccess)
				}
				if fields := result.init.GetProviderState().GetFields(); len(fields) != wantFields {
					t.Errorf("provider_state has %d fields, want %d: the verifier, nonce, redirect URI and state, and the consent mark only with consent",
						len(fields), wantFields)
				}
			}
			for _, req := range []*pluginv1.InitAuthorizeRequest{{Linking: true, Prompt: "login"}, {Linking: true}} {
				picker(t, signInWith(t, p, idp, "alice", req), offline)
			}
			picker(t, signInWith(t, p, idp, "alice", &pluginv1.InitAuthorizeRequest{Prompt: "login"}), false)
			// A configured login prompt is sent as the account picker as well.
			cfg.connection["prompt"] = "login"
			p = newGoogleProvider(t, idp, cfg)
			picker(t, signIn(t, p, idp, "alice"), false)
			picker(t, signInWith(t, p, idp, "alice", &pluginv1.InitAuthorizeRequest{Prompt: "select_account"}), false)
		})
	}
}

// Google currently offers no PAR. If discovery advertises it, Google's
// parameters must travel with the pushed request, never in the browser URL.
func TestGoogleLinkWithPushedAuthorization(t *testing.T) {
	idp := googleIdP(t)
	idp.Set(func(idp *oidctest.IdP) { idp.PAR = true })
	p := newGoogleProvider(t, idp, baseSettings(idp))
	result := signInWith(t, p, idp, "alice", &pluginv1.InitAuthorizeRequest{Linking: true, Prompt: "login"})
	requireAccount(t, result.account)
	if !slices.Equal(queryKeys(t, result.init.GetAuthorizeUrl()), []string{"client_id", "request_uri"}) {
		t.Error("unexpected authorization parameters in the browser URL")
	}
	push := idp.LastPush().Form
	fields := result.init.GetProviderState().GetFields()
	if push.Get("prompt") != "select_account consent" || push.Get("access_type") != "offline" || push.Has("claims") ||
		push.Get("nonce") != fields[stateNonce].GetStringValue() || push.Get("state") != fields[stateState].GetStringValue() ||
		push.Get("code_challenge_method") != "S256" || push.Get("code_challenge") != oidc.S256Challenge(fields[stateCodeVerifier].GetStringValue()) {
		t.Error("the pushed request did not carry the complete Google linking parameters")
	}
}

func TestGoogleTestingCapSurvivesPublishing(t *testing.T) {
	idp := googleIdP(t)
	cfg := withMaxLifetime(withLifetime(baseSettings(idp), "180d"), "7d")
	p := newGoogleProvider(t, idp, cfg)
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	state := parseRefreshFields(account.GetRefreshState())
	if state.capAt.Sub(state.grantedAt) != 7*day || !state.expiresAt.IsZero() {
		t.Fatal("the Testing cap should be recorded separately from a provider expiry hint")
	}
	// A grant saved before the cap field was added picks it up at a check.
	legacy := withStateFields(t, account, func(fields map[string]any) { delete(fields, refreshCapAt) })
	updated := checkAccount(t, p, legacy)
	requireStatus(t, updated, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	if !parseRefreshFields(updated.GetAccount().GetRefreshState()).capAt.Equal(state.capAt) {
		t.Fatal("the existing grant did not pick up its absolute cap")
	}
	old := withStateFields(t, account, func(fields map[string]any) {
		grantedAgo(9 * day)(fields)
		issuedAgo(9 * day)(fields)
		fields[refreshCapAt] = float64(time.Now().Add(-2 * day).Unix())
	})
	published := newGoogleProvider(t, idp, withMaxLifetime(cfg, ""))
	// A success past the recorded cap proves the token outlived it.
	active := checkAccount(t, published, old)
	requireStatus(t, active, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	idp.Revoke()
	requireStatus(t, checkAccount(t, published, active.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
	// If the first check after publishing finds an expired grant instead,
	// the previous cap still protects that person from a false revocation.
	expired := checkAccount(t, published, old)
	requireStatus(t, expired, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	requireStateKeys(t, expired.GetAccount().GetRefreshState(), refreshIDToken, refreshSubject, refreshClientID)
	requireStatus(t, checkAccount(t, published, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
}

func TestGoogleShortCapSurvivesScopeReduction(t *testing.T) {
	idp := googleIdP(t)
	cfg := withMaxLifetime(withLifetime(baseSettings(idp), "180d"), "6d")
	cfg.connection["scopes"] = "openid email profile https://www.googleapis.com/auth/calendar.readonly"
	account := signIn(t, newGoogleProvider(t, idp, cfg), idp, "alice").account
	requireAccount(t, account)

	// The operator reduces scopes. The old grant is still valid on day 6.5,
	// past the configured cap but inside Google's seven-day Testing limit.
	age := 6*day + 12*time.Hour
	stored := withStateFields(t, account, func(fields map[string]any) {
		grantedAgo(age)(fields)
		issuedAgo(12 * time.Hour)(fields)
		fields[refreshCapAt] = fields[refreshCapAt].(float64) - age.Seconds()
	})
	cfg.connection["scopes"] = "openid email profile"
	active := checkAccount(t, newGoogleProvider(t, idp, cfg), stored)
	requireStatus(t, active, statusActive)

	// After the operator clears the setting, the grant expires normally.
	expired := withStateFields(t, active.GetAccount(), func(fields map[string]any) {
		grantedAgo(8 * day)(fields)
		issuedAgo(36 * time.Hour)(fields)
		if capAt, ok := fields[refreshCapAt].(float64); ok {
			fields[refreshCapAt] = capAt - (36 * time.Hour).Seconds()
		}
	})
	p := newGoogleProvider(t, idp, withMaxLifetime(cfg, ""))
	idp.Set(func(i *oidctest.IdP) { i.RefreshError = "invalid_grant" })
	requireStatus(t, checkAccount(t, p, expired), statusUnsupported)
}

// Google's refresh tokens expire after six months without use, and Google
// documents no rotation, so Refresh token lifetime counts from the last
// successful refresh.
func TestGoogleRefreshLifetimeCountsFromLastRefresh(t *testing.T) {
	idp := googleIdP(t)
	p := newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d"))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	// The consent sign-in was 200 days ago.
	old := withStateFields(t, account, func(fields map[string]any) {
		issuedAgo(200 * day)(fields)
		grantedAgo(200 * day)(fields)
	})

	resp := checkAccount(t, p, old)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	issued := unixField(resp.GetAccount().GetRefreshState().GetFields()[refreshIssuedAt])
	if time.Since(issued) > time.Minute {
		t.Fatalf("refresh_issued_at = %v after a successful refresh, want about now", issued)
	}
	granted := unixField(resp.GetAccount().GetRefreshState().GetFields()[refreshGrantedAt])
	if time.Since(granted) < 199*day {
		t.Errorf("refresh_granted_at moved to %v; it counts from sign-in", granted)
	}

	idp.Revoke()
	// Refused right after a successful refresh: a revocation.
	requireStatus(t, checkAccount(t, p, resp.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
	// Never refreshed since the consent sign-in 200 days ago: expiry.
	requireStatus(t, checkAccount(t, p, old), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
}

func TestGoogleConnectionTestMessage(t *testing.T) {
	idp := googleIdP(t)
	p := googleProvider(idp)
	// offline_access typed into Scopes is dropped, so nothing unadvertised
	// is requested.
	typed := baseSettings(idp)
	typed.connection["scopes"] = "openid email profile offline_access"
	resp := runTest(t, p, typed)
	if !resp.GetOk() {
		t.Fatalf("filtered offline_access must not fail the connection test: %+v", resp.GetSteps())
	}
	blank := stepsByID(resp)[stepScopes].GetMessage()
	for _, want := range []string{
		"access_type=offline", "Leave Prompt on Provider default", "set Prompt to Always ask for consent (consent)",
		"Refresh token lifetime is not set", "set it to 180d", "account picker", "anyone with a Google Account",
	} {
		if !strings.Contains(blank, want) {
			t.Errorf("scopes message lacks %q: %q", want, blank)
		}
	}
	for _, absent := range []string{"Not advertised", "Google has no", "longer than Google's six months"} {
		if strings.Contains(blank, absent) {
			t.Errorf("scopes message has %q: %q", absent, blank)
		}
	}
	set := stepsByID(runTest(t, p, withMaxLifetime(withLifetime(baseSettings(idp), "180d"), "90d")))[stepScopes].GetMessage()
	for _, want := range []string{"Refresh token lifetime is 180d", "Refresh token absolute lifetime is 90d"} {
		if !strings.Contains(set, want) {
			t.Errorf("scopes message lacks %q: %q", want, set)
		}
	}
	if strings.Contains(set, "longer than Google's six months") {
		t.Errorf("scopes message objects to the recommended lifetime: %q", set)
	}

	// Settings Google is known to handle differently each get their own note.
	for _, tt := range []struct {
		name string
		edit func(connection map[string]any)
		want string
	}{
		{"lifetime above six months", func(c map[string]any) { c["refresh_token_lifetime"] = "365d" }, "longer than Google's six months"},
		{"lifetime zero", func(c map[string]any) { c["refresh_token_lifetime"] = "0" }, "Refresh token lifetime is not set"},
		{"consent already set", func(c map[string]any) { c["prompt"] = "consent" }, "Prompt is Always ask for consent (consent)"},
		{"login chosen", func(c map[string]any) { c["prompt"] = "login" }, "With the Prompt chosen, Google asks for consent when needed"},
		{"the account picker chosen", func(c map[string]any) { c["prompt"] = "select_account" },
			"With the Prompt chosen, Google asks for consent when needed (linking always requests consent)."},
		{"a chosen prompt is not sent back to the default", func(c map[string]any) { c["prompt"] = "select_account" },
			"until the affected people sign in again, then switch back."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseSettings(idp)
			tt.edit(cfg.connection)
			resp := runTest(t, p, cfg)
			if !resp.GetOk() {
				t.Fatalf("connection test failed: %+v", resp.GetSteps())
			}
			msg := stepsByID(resp)[stepScopes].GetMessage()
			if !strings.Contains(msg, tt.want) {
				t.Errorf("scopes message lacks %q: %q", tt.want, msg)
			}
			if c := cfg.connection["prompt"]; c != nil && strings.Contains(msg, "Provider default") != (c == "consent") {
				t.Errorf("only the consent sentence may name Provider default once another Prompt is chosen: %q", msg)
			}
		})
	}
}

// Google sends refresh_token_expires_in for a token with a fixed end. It is a
// lifetime hint with Google's method alone.
func TestGoogleRefreshTokenExpiresIn(t *testing.T) {
	t.Run("Google: the hint makes a refusal inside it a revocation", func(t *testing.T) {
		idp := googleIdP(t)
		idp.Set(func(idp *oidctest.IdP) { idp.RefreshTokenExpiresIn = 3600 })
		p := newGoogleProvider(t, idp, baseSettings(idp))
		account := signIn(t, p, idp, "alice").account
		requireAccount(t, account)
		expires := unixField(account.GetRefreshState().GetFields()[refreshExpiresAt])
		if until := time.Until(expires); until < 59*time.Minute || until > 61*time.Minute {
			t.Fatalf("refresh_expires_at = %v, want about an hour from now", expires)
		}
		idp.Revoke()
		requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
	})
	t.Run("another issuer: the field is not read", func(t *testing.T) {
		idp := newIdP(t)
		idp.Set(func(idp *oidctest.IdP) { idp.RefreshTokenExpiresIn = 3600 })
		p := newProvider(t, baseSettings(idp))
		account := signIn(t, p, idp, "alice").account
		requireAccount(t, account)
		requireStateKeys(t, account.GetRefreshState(), refreshToken, refreshIssuedAt, refreshGrantedAt, refreshIDToken, refreshSubject, refreshClientID)
		idp.Revoke()
		requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	})
}

// Google documents no rotation, so a refresh whose answer was lost is taken
// to leave the stored token valid, and a later refusal inside the lifetime
// is still a revocation.
func TestGoogleLostRefreshAnswerKeepsRevocations(t *testing.T) {
	idp := googleIdP(t)
	p := newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d"))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	idp.Set(func(idp *oidctest.IdP) { idp.LoseRefreshResponse = 502 })
	lost := checkAccount(t, p, account)
	requireStatus(t, lost, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
	if !lost.GetAccount().GetRefreshState().GetFields()[refreshUncertain].GetBoolValue() {
		t.Fatal("a lost refresh answer did not mark the state uncertain")
	}
	idp.Set(func(idp *oidctest.IdP) { idp.LoseRefreshResponse = 0 })
	idp.Revoke()
	requireStatus(t, checkAccount(t, p, lost.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
}

// Silo does not know a check's outcome until an answer settles it, and counts
// the next refusal as unsupported until then. An answer with a refresh_state
// settles it, so a check that could not redeem the token hands it back, or an
// outage would hide a revocation that follows it.
func TestGoogleUnredeemedTokenIsHandedBack(t *testing.T) {
	tests := []struct {
		name    string
		outage  func(*oidctest.IdP)
		change  func(connection map[string]any)
		timeout time.Duration
	}{
		{name: "signing keys do not load", outage: func(idp *oidctest.IdP) { idp.JWKSStatus = 503 }},
		{name: "signing keys hang", outage: func(idp *oidctest.IdP) { idp.JWKSDelay = time.Minute }, timeout: 2 * time.Second},
		{name: "client secret refused", outage: func(idp *oidctest.IdP) { idp.ClientSecret = "rotated-at-google" }},
		{name: "settings incomplete", change: func(connection map[string]any) { connection["client_id"] = "" }},
		{name: "too little time left", timeout: minRefreshBudget - time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp := googleIdP(t)
			account := signIn(t, newGoogleProvider(t, idp, baseSettings(idp)), idp, "alice").account
			requireAccount(t, account)
			cfg := baseSettings(idp)
			if tt.change != nil {
				tt.change(cfg.connection)
			}
			// A new provider holds no signing keys, so the check loads them.
			p := newGoogleProvider(t, idp, cfg)
			if tt.outage != nil {
				idp.Set(tt.outage)
			}
			ctx, cancel := context.WithTimeout(context.Background(), cmp.Or(tt.timeout, time.Minute))
			defer cancel()
			resp := checkAccountCtx(t, ctx, p, account)
			if ctx.Err() != nil {
				t.Error("the answer came after Silo stopped waiting for it")
			}
			requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
			if got, want := storedRefreshToken(resp.GetAccount()), storedRefreshToken(account); got != want {
				t.Errorf("refresh token in the answer = %q, want the stored one", got)
			}
		})
	}
	t.Run("another issuer may have rotated it: no state", func(t *testing.T) {
		idp := newIdP(t)
		account := signIn(t, newProvider(t, baseSettings(idp)), idp, "alice").account
		requireAccount(t, account)
		p := newProvider(t, baseSettings(idp))
		idp.Set(func(idp *oidctest.IdP) { idp.JWKSStatus = 503 })
		resp := checkAccount(t, p, account)
		requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
		if state := resp.GetAccount().GetRefreshState(); state != nil {
			t.Errorf("refresh_state = %v, want none", state.AsMap())
		}
	})
}

// A sign-in without a refresh token leaves the stored one in place, so it can
// outlive a change of client ID. Only the client a refresh token was issued to
// can redeem it: presenting it as another would read as an outage, which never
// ends the sessions, or as a revocation nobody made.
func TestGoogleClientChangeStopsUsingTheOldToken(t *testing.T) {
	idp := googleIdP(t)
	oldClient := withLifetime(baseSettings(idp), "180d")
	account := signIn(t, newGoogleProvider(t, idp, oldClient), idp, "alice").account
	requireAccount(t, account)

	// Another client in the same Google Cloud project: alice's consent covers
	// it, so signing in again brings no refresh token.
	oldID := idp.ClientID
	idp.Set(func(idp *oidctest.IdP) { idp.ClientID = "silo-new" })
	p := newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d"))
	again := signIn(t, p, idp, "alice").account
	requireAccount(t, again)
	if state := again.GetRefreshState(); state != nil {
		t.Fatalf("an ordinary sign-in after consent sent refresh_state %v", state.AsMap())
	}
	tokens := tokenCount(idp)
	resp := checkAccount(t, p, account)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
	if tokenCount(idp) != tokens {
		t.Error("the old client's refresh token was presented for the new client")
	}

	t.Run("a sign-in with consent makes the account checkable again", func(t *testing.T) {
		cfg := withLifetime(baseSettings(idp), "180d")
		cfg.connection["prompt"] = "consent"
		p := newGoogleProvider(t, idp, cfg)
		fresh := signIn(t, p, idp, "alice").account
		requireAccount(t, fresh)
		requireStatus(t, checkAccount(t, p, fresh), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	})
	t.Run("putting the client ID back resumes the checks", func(t *testing.T) {
		// The token was kept, so a mistaken client ID costs no one theirs.
		idp.Set(func(idp *oidctest.IdP) { idp.ClientID = oldID })
		requireStatus(t, checkAccount(t, newGoogleProvider(t, idp, oldClient), resp.GetAccount()),
			pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	})
}

// Google's refresh token means nothing to another provider. After a change of
// issuer, presenting it would hand it to that provider, and the refusal would
// read as a revocation nobody made.
func TestGoogleTokenIsNotSentToAnotherIssuer(t *testing.T) {
	for _, iss := range []string{"exact", "schemeless"} {
		t.Run(iss+" iss in the stored ID token", func(t *testing.T) {
			google := googleIdP(t)
			if iss == "schemeless" {
				bare := strings.TrimPrefix(google.Issuer, "https://")
				google.Set(func(idp *oidctest.IdP) {
					idp.MutateIDToken = func(claims map[string]any) { claims["iss"] = bare }
				})
			}
			p := newGoogleProvider(t, google, withLifetime(baseSettings(google), "180d"))
			account := signIn(t, p, google, "alice").account
			requireAccount(t, account)

			other := newIdP(t)
			if err := p.Configure(context.Background(), withLifetime(baseSettings(other), "30d").entries(t)); err != nil {
				t.Fatal(err)
			}
			resp := checkAccount(t, p, account)
			requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
			if tokenCount(other) != 0 {
				t.Error("Google's refresh token was presented to the new issuer")
			}

			// The token was kept, so changing the issuer back resumes the checks.
			if err := p.Configure(context.Background(), withLifetime(baseSettings(google), "180d").entries(t)); err != nil {
				t.Fatal(err)
			}
			requireStatus(t, checkAccount(t, p, resp.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
		})
	}
}

// Google refuses a refresh with these errors for as long as the account may
// not use Silo's client. Read as an outage, they would let the sessions slide
// without end.
func TestGoogleRestrictionIsNotAnOutage(t *testing.T) {
	for _, code := range []string{"admin_policy_enforced", "org_internal", "access_denied"} {
		t.Run(code, func(t *testing.T) {
			idp := googleIdP(t)
			p := newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d"))
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			idp.Set(func(idp *oidctest.IdP) { idp.RefreshError = code })
			restricted := checkAccount(t, p, account)
			requireStatus(t, restricted, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
			// The token was kept, so checks resume once the restriction is lifted.
			idp.Set(func(idp *oidctest.IdP) { idp.RefreshError = "" })
			requireStatus(t, checkAccount(t, p, restricted.GetAccount()), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
		})
	}
}

// Google documents iss as "https://accounts.google.com or
// accounts.google.com". The account key keeps the exact issuer either way.
func TestGoogleSchemelessIssuer(t *testing.T) {
	schemeless := func(idp *oidctest.IdP) func(map[string]any) {
		bare := strings.TrimPrefix(idp.Issuer, "https://")
		return func(claims map[string]any) { claims["iss"] = bare }
	}
	t.Run("Google: accepted, and the account key keeps the exact issuer", func(t *testing.T) {
		idp := googleIdP(t)
		idp.Set(func(idp *oidctest.IdP) { idp.MutateIDToken = schemeless(idp) })
		p := newGoogleProvider(t, idp, baseSettings(idp))
		account := signIn(t, p, idp, "alice").account
		requireAccount(t, account)
		if want := idp.Issuer + "|alice-sub"; account.GetExternalSubject() != want {
			t.Fatalf("external subject = %q, want %q", account.GetExternalSubject(), want)
		}
		// A refreshed ID token in the same form.
		requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
		// No ID token on refresh: the stored one's iss is reused.
		idp.Set(func(idp *oidctest.IdP) { idp.OmitIDTokenOnRefresh = true })
		requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	})
	t.Run("Google with offline access off: accepted too", func(t *testing.T) {
		idp := googleIdP(t)
		idp.Set(func(idp *oidctest.IdP) { idp.MutateIDToken = schemeless(idp) })
		cfg := baseSettings(idp)
		cfg.connection["request_offline_access"] = false
		p := newGoogleProvider(t, idp, cfg)
		account := signIn(t, p, idp, "alice").account
		requireAccount(t, account)
		if want := idp.Issuer + "|alice-sub"; account.GetExternalSubject() != want {
			t.Fatalf("external subject = %q, want %q", account.GetExternalSubject(), want)
		}
	})
	t.Run("another issuer: refused", func(t *testing.T) {
		idp := newIdP(t)
		idp.Set(func(idp *oidctest.IdP) { idp.MutateIDToken = schemeless(idp) })
		p := newProvider(t, baseSettings(idp))
		requireDenial(t, signIn(t, p, idp, "alice").account, pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, "does not match the issuer")
	})
}

// The issuer alias applies only to Google ID tokens. When signed UserInfo
// includes an issuer, it must still match the configured issuer exactly.
func TestGoogleSignedUserinfoIssuerStaysExact(t *testing.T) {
	idp := googleIdP(t)
	idp.Set(func(i *oidctest.IdP) { i.SignedUserinfo = true })
	p := newGoogleProvider(t, idp, baseSettings(idp))
	requireAccount(t, signIn(t, p, idp, "alice").account)
	idp.Set(func(i *oidctest.IdP) {
		i.MutateUserinfo = func(c map[string]any) {
			delete(c, "iss")
			delete(c, "aud")
		}
	})
	requireAccount(t, signIn(t, p, idp, "alice").account)
	idp.Set(func(i *oidctest.IdP) {
		i.MutateUserinfo = func(c map[string]any) { c["iss"] = strings.TrimPrefix(i.Issuer, "https://") }
	})
	requireDenial(t, signIn(t, p, idp, "alice").account,
		pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, "signed userinfo iss does not match the issuer")
}

// admin_policy_enforced, org_internal and access_denied mean a standing
// restriction at Google only. Another issuer's refusal with one of them stays
// an outage, and the answer carries no state, so a rotating provider's
// unknown outcome is not settled.
func TestRestrictionCodesAtAnotherIssuerStayAnOutage(t *testing.T) {
	for _, code := range googleRestrictions {
		t.Run(code, func(t *testing.T) {
			idp := newIdP(t)
			p := newProvider(t, withLifetime(baseSettings(idp), "30d"))
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			idp.Set(func(idp *oidctest.IdP) { idp.RefreshError = code })
			resp := checkAccount(t, p, account)
			requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
			if state := resp.GetAccount().GetRefreshState(); state != nil {
				t.Errorf("refresh_state has %d fields, want none", len(state.GetFields()))
			}
		})
	}
}

// A check that did not redeem Google's token hands the stored state back as
// it was. The issue time and the recorded cap decide later whether a refusal
// is an expiry or a revocation.
func TestGoogleUnredeemedStateIsHandedBackUnchanged(t *testing.T) {
	for _, tt := range []struct {
		name   string
		outage func(*oidctest.IdP)
		change func(connection map[string]any)
	}{
		{name: "signing keys do not load", outage: func(idp *oidctest.IdP) { idp.JWKSStatus = 503 }},
		{name: "client secret refused", outage: func(idp *oidctest.IdP) { idp.ClientSecret = "rotated-at-google" }},
		{name: "settings incomplete", change: func(connection map[string]any) { connection["client_id"] = "" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := googleIdP(t)
			account := signIn(t, newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d")), idp, "alice").account
			requireAccount(t, account)
			// Granted five days ago in Testing, refreshed three days ago, with
			// the seven-day cap recorded. The cap setting is blank since the
			// project was published.
			stored := withStateFields(t, account, func(fields map[string]any) {
				grantedAgo(5 * day)(fields)
				issuedAgo(3 * day)(fields)
				fields[refreshCapAt] = float64(time.Now().Add(2 * day).Unix())
			})
			cfg := withLifetime(baseSettings(idp), "180d")
			if tt.change != nil {
				tt.change(cfg.connection)
			}
			p := newGoogleProvider(t, idp, cfg)
			if tt.outage != nil {
				idp.Set(tt.outage)
			}
			resp := checkAccount(t, p, stored)
			requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
			if !proto.Equal(resp.GetAccount().GetRefreshState(), stored.GetRefreshState()) {
				got, want := parseRefreshFields(resp.GetAccount().GetRefreshState()), parseRefreshFields(stored.GetRefreshState())
				t.Errorf("refresh_state changed: issued %d (stored %d), granted %d (stored %d), cap %d (stored %d), same token %v, same ID token %v",
					got.issuedAt.Unix(), want.issuedAt.Unix(), got.grantedAt.Unix(), want.grantedAt.Unix(),
					got.capAt.Unix(), want.capAt.Unix(), got.refresh == want.refresh, got.idToken == want.idToken)
			}
		})
	}
}

// A cap recorded for a grant is lowered by a lower setting and never raised
// by a higher one. Google ends a Testing-era token after seven days whatever
// the setting says later, and that refusal is an expiry, not a revocation. A
// cap that was too low clears itself at the first successful refresh past it.
func TestGoogleRecordedCapIsNotRaisedByTheSetting(t *testing.T) {
	idp := googleIdP(t)
	cfg := withMaxLifetime(withLifetime(baseSettings(idp), "180d"), "7d")
	account := signIn(t, newGoogleProvider(t, idp, cfg), idp, "alice").account
	requireAccount(t, account)
	raised := newGoogleProvider(t, idp, withMaxLifetime(cfg, "30d"))

	// Granted five days ago with the seven-day cap recorded: a check under
	// the raised setting keeps that cap.
	inside := withStateFields(t, account, func(fields map[string]any) {
		grantedAgo(5 * day)(fields)
		issuedAgo(day)(fields)
		fields[refreshCapAt] = float64(time.Now().Add(2 * day).Unix())
	})
	want := parseRefreshFields(inside.GetRefreshState()).capAt
	resp := checkAccount(t, raised, inside)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	if got := parseRefreshFields(resp.GetAccount().GetRefreshState()).capAt; !got.Equal(want) {
		t.Errorf("refresh_cap_at = %v after a check under a raised setting, want it kept at %v", got, want)
	}

	// Granted eight days ago: Google has ended the token at the recorded cap.
	past := withStateFields(t, account, func(fields map[string]any) {
		grantedAgo(8 * day)(fields)
		issuedAgo(2 * day)(fields)
		fields[refreshCapAt] = float64(time.Now().Add(-day).Unix())
	})
	idp.Revoke()
	requireStatus(t, checkAccount(t, raised, past), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
}

// Only Google's grants record a cap. For another issuer the absolute lifetime
// is read from the setting at each refusal, so a corrected setting takes
// effect at once, and a cap in a state the plugin did not write is ignored.
func TestAnotherIssuerRecordsNoCap(t *testing.T) {
	idp := newIdP(t)
	p := newProvider(t, withMaxLifetime(withLifetime(baseSettings(idp), "30d"), "7d"))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	requireStateKeys(t, account.GetRefreshState(), refreshToken, refreshIssuedAt, refreshGrantedAt, refreshIDToken, refreshSubject, refreshClientID)
	resp := checkAccount(t, p, account)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	requireStateKeys(t, resp.GetAccount().GetRefreshState(), refreshToken, refreshIssuedAt, refreshGrantedAt, refreshIDToken, refreshSubject, refreshClientID, refreshNonce)

	capped := withStateFields(t, account, func(fields map[string]any) {
		fields[refreshCapAt] = float64(time.Now().Add(-day).Unix())
	})
	idp.Revoke()
	requireStatus(t, checkAccount(t, p, capped), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED)
}

// What Google's prompt rules refuse fails the sign-in start instead of
// starting a sign-in with another prompt. Silo itself sends neither request:
// it adds login to every link, and its settings form offers neither value.
func TestGoogleInitAuthorizeRefusesUnusablePrompts(t *testing.T) {
	idp := googleIdP(t)
	p := newGoogleProvider(t, idp, baseSettings(idp))
	for _, tt := range []struct {
		name string
		req  *pluginv1.InitAuthorizeRequest
		want string
	}{
		{"a silent link", &pluginv1.InitAuthorizeRequest{Linking: true, Prompt: "none"}, "interactive sign-in"},
		{"the create prompt", &pluginv1.InitAuthorizeRequest{Prompt: "create"}, "create prompt"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.req.RedirectUri, tt.req.State = testRedirect, "host-state"
			resp, err := p.InitAuthorize(context.Background(), tt.req)
			if status.Code(err) != codes.InvalidArgument || !strings.Contains(status.Convert(err).Message(), tt.want) {
				t.Fatalf("InitAuthorize = a URL of %d bytes, %v; want InvalidArgument naming the %s", len(resp.GetAuthorizeUrl()), err, tt.want)
			}
		})
	}
}

// An unusable refresh must leave Google's lifetime and cap unchanged.
func TestGoogleAnswerWithoutTokensRestartsNothing(t *testing.T) {
	idp := googleIdP(t)
	// Even without UserInfo, an ID token alone must not reset the clock.
	idp.Set(func(i *oidctest.IdP) {
		i.MutateDiscovery = func(doc map[string]any) { delete(doc, "userinfo_endpoint") }
	})
	p := newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d"))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	// Last used 200 days ago, under a cap that has passed since.
	old := withStateFields(t, account, func(fields map[string]any) {
		issuedAgo(200 * day)(fields)
		grantedAgo(200 * day)(fields)
		fields[refreshCapAt] = float64(time.Now().Add(-193 * day).Unix())
	})
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"empty response", nil},
		{"ID token only", func(r map[string]any) { delete(r, "access_token") }},
		{"unusable credential", func(r map[string]any) { r["access_token"] = " " }},
		{"wrong type", func(r map[string]any) { r["token_type"] = "DPoP" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp.Set(func(i *oidctest.IdP) {
				i.EmptyRefreshAnswer = tc.mutate == nil
				i.MutateTokenResponse = tc.mutate
			})
			resp := checkAccount(t, p, old)
			requireStatus(t, resp, statusUnsupported)
			got, want := parseRefreshFields(resp.GetAccount().GetRefreshState()), parseRefreshFields(old.GetRefreshState())
			if !got.issuedAt.Equal(want.issuedAt) || !got.capAt.Equal(want.capAt) || got.refresh != want.refresh {
				t.Error("unusable response changed the refresh token or its lifetime")
			}
			old.RefreshState = resp.GetAccount().GetRefreshState()
		})
	}
	idp.Set(func(i *oidctest.IdP) { i.MutateTokenResponse = nil })
	idp.Revoke()
	requireStatus(t, checkAccount(t, p, old), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED)
}

// refresh_token_expires_in is a lifetime only within a sane bound. A value
// that would wrap the duration, or that no Google token has, is no hint.
func TestGoogleRefreshTokenExpiresInBound(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cfg := Config{Issuer: oidc.GoogleIssuer}
	bound := int64(googleMaxExpiryHint / time.Second)
	for _, tt := range []struct {
		seconds int64
		hint    bool
	}{
		{604799, true},
		{bound, true},
		{bound + 1, false},
		{9223372037, false},  // wraps to a time in the past
		{18446744074, false}, // wraps to about now
	} {
		var token oidc.TokenResponse
		body := fmt.Sprintf(`{"refresh_token":"token","refresh_token_expires_in":%d}`, tt.seconds)
		if err := json.Unmarshal([]byte(body), &token); err != nil {
			t.Fatal(err)
		}
		got := refreshExpiry(cfg, &token, now)
		if tt.hint && !got.Equal(now.Add(time.Duration(tt.seconds)*time.Second)) {
			t.Errorf("%d seconds: expiry = %v, want %d seconds after %v", tt.seconds, got, tt.seconds, now)
		}
		if !tt.hint && !got.IsZero() {
			t.Errorf("%d seconds: expiry = %v, want no hint", tt.seconds, got)
		}
	}
}

// A recorded cap follows the setting down. With the setting lowered from 30d
// to 7d, the next check records the seven-day cap, which then outlives a
// cleared setting.
func TestGoogleRecordedCapIsLoweredByTheSetting(t *testing.T) {
	idp := googleIdP(t)
	cfg := withMaxLifetime(withLifetime(baseSettings(idp), "180d"), "30d")
	account := signIn(t, newGoogleProvider(t, idp, cfg), idp, "alice").account
	requireAccount(t, account)
	// Granted five days ago with the 30-day cap recorded.
	stored := withStateFields(t, account, func(fields map[string]any) {
		grantedAgo(5 * day)(fields)
		issuedAgo(day)(fields)
		fields[refreshCapAt] = float64(time.Now().Add(25 * day).Unix())
	})
	granted := parseRefreshFields(stored.GetRefreshState()).grantedAt
	// A setting 12 hours below the recorded cap lowers it as well.
	for setting, lifetime := range map[string]time.Duration{"7d": 7 * day, "708h": 708 * time.Hour} {
		resp := checkAccount(t, newGoogleProvider(t, idp, withMaxLifetime(cfg, setting)), stored)
		requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
		if got, want := parseRefreshFields(resp.GetAccount().GetRefreshState()).capAt, granted.Add(lifetime); !got.Equal(want) {
			t.Errorf("refresh_cap_at = %v after a check under a setting of %s, want %v", got, setting, want)
		}
	}
}

// Google's refresh answer restarts the lifetime clock by its access token. An
// answer with an access token and no ID token is a successful refresh too.
func TestGoogleRefreshWithoutIDTokenRestartsTheClock(t *testing.T) {
	idp := googleIdP(t)
	idp.Set(func(idp *oidctest.IdP) { idp.OmitIDTokenOnRefresh = true })
	p := newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d"))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	old := withStateFields(t, account, func(fields map[string]any) {
		issuedAgo(200 * day)(fields)
		grantedAgo(200 * day)(fields)
	})
	resp := checkAccount(t, p, old)
	requireStatus(t, resp, pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE)
	if issued := parseRefreshFields(resp.GetAccount().GetRefreshState()).issuedAt; time.Since(issued) > time.Minute {
		t.Errorf("refresh_issued_at = %v after a refresh without an ID token, want about now", issued)
	}
}

// The bound on refresh_token_expires_in is ten years, as a literal.
func TestGoogleRefreshTokenExpiresInBoundIsTenYears(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cfg := Config{Issuer: oidc.GoogleIssuer}
	for seconds, hint := range map[int64]bool{315_360_000: true, 315_360_001: false} {
		var token oidc.TokenResponse
		body := fmt.Sprintf(`{"refresh_token":"token","refresh_token_expires_in":%d}`, seconds)
		if err := json.Unmarshal([]byte(body), &token); err != nil {
			t.Fatal(err)
		}
		if got := refreshExpiry(cfg, &token, now); got.IsZero() == hint {
			t.Errorf("%d seconds: expiry = %v, want a hint: %v", seconds, got, hint)
		}
	}
}

// The other answers that hand Google's state back without a redeemed token
// leave it as it was too: a standing restriction, a refresh whose answer was
// lost (which only adds the uncertain mark), and a grant that does not match
// the settings.
func TestGoogleKeptStateIsHandedBackUnchanged(t *testing.T) {
	for _, tt := range []struct {
		name      string
		outage    func(*oidctest.IdP)
		change    func(connection map[string]any)
		want      pluginv1.CheckAccountStatus
		uncertain bool
	}{
		{name: "Google restricts the account", outage: func(idp *oidctest.IdP) { idp.RefreshError = "admin_policy_enforced" },
			want: pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED},
		{name: "the refresh answer is lost", outage: func(idp *oidctest.IdP) { idp.LoseRefreshResponse = 502 },
			want: pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE, uncertain: true},
		{name: "client ID changed", change: func(connection map[string]any) { connection["client_id"] = "silo-new" },
			want: pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := googleIdP(t)
			account := signIn(t, newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d")), idp, "alice").account
			requireAccount(t, account)
			stored := withStateFields(t, account, func(fields map[string]any) {
				grantedAgo(5 * day)(fields)
				issuedAgo(3 * day)(fields)
				fields[refreshCapAt] = float64(time.Now().Add(2 * day).Unix())
			})
			cfg := withLifetime(baseSettings(idp), "180d")
			if tt.change != nil {
				tt.change(cfg.connection)
			}
			p := newGoogleProvider(t, idp, cfg)
			if tt.outage != nil {
				idp.Set(tt.outage)
			}
			resp := checkAccount(t, p, stored)
			requireStatus(t, resp, tt.want)
			got, want := parseRefreshFields(resp.GetAccount().GetRefreshState()), parseRefreshFields(stored.GetRefreshState())
			if !got.issuedAt.Equal(want.issuedAt) || !got.grantedAt.Equal(want.grantedAt) || !got.capAt.Equal(want.capAt) ||
				!got.expiresAt.Equal(want.expiresAt) || got.refresh != want.refresh || got.idToken != want.idToken ||
				got.sub != want.sub || got.uncertain != tt.uncertain {
				t.Errorf("refresh_state changed: issued %d (stored %d), granted %d (stored %d), cap %d (stored %d), same token %v, uncertain %v (want %v)",
					got.issuedAt.Unix(), want.issuedAt.Unix(), got.grantedAt.Unix(), want.grantedAt.Unix(),
					got.capAt.Unix(), want.capAt.Unix(), got.refresh == want.refresh, got.uncertain, tt.uncertain)
			}
		})
	}
}
