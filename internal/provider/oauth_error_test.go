package provider

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

func TestGoogleRefreshReauthentication(t *testing.T) {
	const (
		reauth  = pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED
		revoked = pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED
	)
	for _, tc := range []struct {
		name    string
		google  bool
		subtype string
		want    pluginv1.CheckAccountStatus
	}{
		{"session expired", true, "invalid_rapt", reauth},
		{"reauthentication required", true, "rapt_required", reauth},
		{"plain invalid_grant", true, "", revoked},
		{"unknown subtype", true, "unrecognized", revoked},
		{"other issuer", false, "invalid_rapt", revoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idp := newIdP(t)
			idp.Set(func(idp *oidctest.IdP) { idp.Google = tc.google })
			cfg := withLifetime(baseSettings(idp), "180d")
			var p *Provider
			if tc.google {
				p = newGoogleProvider(t, idp, cfg)
			} else {
				p = newProvider(t, cfg)
			}
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			idp.Set(func(idp *oidctest.IdP) {
				idp.RefreshError, idp.RefreshErrorSubtype = "invalid_grant", tc.subtype
			})
			resp := checkAccount(t, p, account)
			requireStatus(t, resp, tc.want)
			requireStateKeys(t, resp.GetAccount().GetRefreshState(), refreshIDToken, refreshSubject, refreshClientID)
		})
	}
}

func TestRefreshErrorLogsExcludeProviderText(t *testing.T) {
	idp := googleIdP(t)
	p := newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d"))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	var logs bytes.Buffer
	p.logger = slog.New(slog.NewTextHandler(&logs, nil))
	for _, code := range []string{"admin_policy_enforced", "invalid_grant", "echoed-code"} {
		t.Run(code, func(t *testing.T) {
			logs.Reset()
			idp.Set(func(idp *oidctest.IdP) {
				idp.RefreshError = code
				idp.RefreshErrorDescription = storedRefreshToken(account)
				idp.RefreshErrorSubtype = "echoed-subtype"
			})
			checkAccount(t, p, account)
			if logs.Len() == 0 {
				t.Fatal("expected the refresh failure to be logged")
			}
			for _, secret := range []string{storedRefreshToken(account), "echoed-code", "echoed-subtype"} {
				if strings.Contains(logs.String(), secret) {
					t.Error("the refresh failure log repeated text from the provider")
				}
			}
		})
	}
}

func TestUnknownOAuthErrorIsRedactedDuringProbeAndSignIn(t *testing.T) {
	idp := newIdP(t)
	const secret = "echoed-client-secret"
	idp.Set(func(idp *oidctest.IdP) { idp.BadClientStatus, idp.BadClientError = 401, secret })
	cfg := baseSettings(idp)
	cfg.connection["client_secret"] = secret
	var logs bytes.Buffer
	p := newProviderWithLog(t, cfg, &logs)
	step := lastStep(runTest(t, p, cfg))
	if step.GetId() != stepClient || step.GetOk() || !strings.Contains(step.GetMessage(), "unknown_error") {
		t.Error("expected a redacted client credentials failure")
	}
	account := signIn(t, p, idp, "alice").account
	requireDenial(t, account, pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE, "unknown_error")
	if strings.Contains(step.GetMessage()+account.GetDenialDetail()+logs.String(), secret) {
		t.Error("the connection test, denial or log echoed the client secret")
	}
}

// Google's reauthentication answer is invalid_grant with a rapt subtype. The
// subtype on any other error does not drop the refresh token.
func TestGoogleReauthenticationNeedsInvalidGrant(t *testing.T) {
	for _, tt := range []struct {
		name, code, subtype string
		want                pluginv1.CheckAccountStatus
	}{
		{"a restriction", "access_denied", "invalid_rapt", pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED},
		{"a transient error", "temporarily_unavailable", "rapt_required", pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := googleIdP(t)
			p := newGoogleProvider(t, idp, withLifetime(baseSettings(idp), "180d"))
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			idp.Set(func(idp *oidctest.IdP) { idp.RefreshError, idp.RefreshErrorSubtype = tt.code, tt.subtype })
			resp := checkAccount(t, p, account)
			requireStatus(t, resp, tt.want)
			if storedRefreshToken(resp.GetAccount()) != storedRefreshToken(account) {
				t.Error("the answer did not hand the stored refresh token back")
			}
		})
	}
}

// A provider's own fixed error words reach the log, where they tell the
// operator what the provider objects to. Any other word stays redacted.
func TestProviderTokenErrorCodesAreReported(t *testing.T) {
	idp := newIdP(t)
	var logs bytes.Buffer
	p := newProviderWithLog(t, withLifetime(baseSettings(idp), "30d"), &logs)
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	for _, code := range []string{"not_allowed", "invalid_resource", "mfa_required"} {
		logs.Reset()
		idp.Set(func(idp *oidctest.IdP) { idp.RefreshError = code })
		requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
		if !strings.Contains(logs.String(), code) {
			t.Errorf("the log does not name %s: %q", code, logs.String())
		}
	}
	// Only the exact word passes: not another case, and not a listed word
	// with text before or after it. Two words that no provider in the README
	// sends for these grants are not on the list either.
	for _, word := range []string{
		"Not_Allowed", "not_allowed: echoed-text", "echoed-not_allowed", "not_allowed_too",
		"request_forbidden", "token_inactive",
	} {
		logs.Reset()
		idp.Set(func(idp *oidctest.IdP) { idp.RefreshError = word })
		requireStatus(t, checkAccount(t, p, account), pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE)
		if log := logs.String(); !strings.Contains(log, "unknown_error") || strings.Contains(log, "llowed") || strings.Contains(log, word) {
			t.Errorf("%q, a word outside the lists, was not redacted: %q", word, log)
		}
	}
}

// The text a provider adds to a refused code exchange may repeat the code or
// another request value. It reaches neither the denial detail nor the log.
func TestCodeExchangeErrorDescriptionIsNotRepeated(t *testing.T) {
	idp := newIdP(t)
	var logs bytes.Buffer
	p := newProviderWithLog(t, baseSettings(idp), &logs)
	init, err := p.InitAuthorize(context.Background(), &pluginv1.InitAuthorizeRequest{RedirectUri: testRedirect, State: "host-state"})
	if err != nil {
		t.Fatal(err)
	}
	// The test provider refuses a code it never issued with invalid_grant
	// and the description "unknown code".
	const code = "code-5f1c-never-issued"
	resp, err := p.ExchangeCode(context.Background(), &pluginv1.ExchangeCodeRequest{
		Code: code, State: "host-state", RedirectUri: testRedirect, ProviderState: init.GetProviderState(),
	})
	if err != nil {
		t.Fatal(err)
	}
	requireDenial(t, resp, pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, "400 invalid_grant")
	for where, text := range map[string]string{"denial detail": resp.GetDenialDetail(), "log": logs.String()} {
		if strings.Contains(text, "unknown code") || strings.Contains(text, code) {
			t.Errorf("the %s repeats the provider's description or the code: %q", where, text)
		}
	}
}
