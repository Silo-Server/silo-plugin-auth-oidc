package provider

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidctest"
)

// The tests in this file pin what real providers send. A stricter check once
// refused these sign-ins, or left accounts that were never checked again: Silo
// then kept the sessions of people who had lost their access. So each test
// also takes the access away and expects the next check to notice.

const (
	statusActive       = pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE
	statusNotPermitted = pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED
	statusUnavailable  = pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE
	statusUnsupported  = pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED
)

// recheck runs one account check and keeps the state it returns, as Silo does.
func recheck(t *testing.T, p *Provider, account *pluginv1.AuthenticateResponse, want pluginv1.CheckAccountStatus) *pluginv1.CheckAccountResponse {
	t.Helper()
	resp := checkAccount(t, p, account)
	requireStatus(t, resp, want)
	if state := resp.GetAccount().GetRefreshState(); state != nil {
		account.RefreshState = state
	}
	return resp
}

// leaveGroups takes login out of every group at the provider.
func leaveGroups(idp *oidctest.IdP, login string) {
	idp.Set(func(idp *oidctest.IdP) { idp.Users[login].IDTokenClaims["groups"] = []any{} })
}

// Providers name more audiences than Silo's client: Zitadel every client of
// the project and the project itself, a Keycloak audience mapper any client,
// and Oracle its issuer, with an azp it documents as optional.
func TestProviderAddsAudiences(t *testing.T) {
	for _, tt := range []struct {
		name string
		aud  []any
		azp  string
	}{
		{"Zitadel project with another client", []any{"silo", "another-client", "290000000000000001"}, "silo"},
		{"Keycloak audience mapper", []any{"account", "silo"}, "silo"},
		{"Oracle without azp", []any{"silo", "https://identity.oraclecloud.com/"}, ""},
		{"client ID listed twice", []any{"silo", "silo"}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := newIdP(t)
			idp.Set(func(idp *oidctest.IdP) {
				idp.RotateRefreshTokens = true
				idp.MutateIDToken = func(c map[string]any) {
					c["aud"] = tt.aud
					if tt.azp != "" {
						c["azp"] = tt.azp
					}
				}
			})
			cfg := groupsSettings(idp)
			cfg.connection["provider_logout"] = true
			p := newProvider(t, cfg)
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			recheck(t, p, account, statusActive)

			logout, err := p.EndSessionUrl(t.Context(), &pluginv1.AuthEndSessionUrlRequest{RefreshState: account.GetRefreshState()})
			if err != nil {
				t.Fatal(err)
			}
			if !mustQuery(t, logout.GetUrl()).Has("id_token_hint") {
				t.Error("the logout URL has no ID token hint")
			}

			leaveGroups(idp, "alice")
			recheck(t, p, account, statusNotPermitted)
		})
	}
}

// Keycloak moves auth_time forward when the person enters the password again
// for another application in the same browser session. The offline session in
// its database keeps the older value, so a restart moves it back.
func TestProviderMovesAuthTime(t *testing.T) {
	const signedIn = 1_700_000_000
	idp := newIdP(t)
	authTime := func(value any) {
		idp.Set(func(idp *oidctest.IdP) {
			idp.RotateRefreshTokens = true
			idp.MutateIDToken = func(c map[string]any) { c["auth_time"] = value }
		})
	}
	p := newProvider(t, groupsSettings(idp))
	authTime(signedIn)
	alice, bob := signIn(t, p, idp, "alice").account, signIn(t, p, idp, "bob").account
	requireAccount(t, alice)
	requireAccount(t, bob)
	for _, value := range []any{signedIn + 600, signedIn - 600, "1700000000", nil} {
		authTime(value)
		recheck(t, p, alice, statusActive)
	}

	idp.Set(func(idp *oidctest.IdP) { idp.Users["bob"].IDTokenClaims["groups"] = []any{"silo-users"} })
	if role := recheck(t, p, bob, statusActive).GetAccount().GetManagedRole(); role != pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_USER {
		t.Errorf("managed_role = %s after bob left the admin group, want USER", role)
	}
	leaveGroups(idp, "alice")
	recheck(t, p, alice, statusNotPermitted)
}

// Keycloak builds aud from its current mappers, so an administrator's change
// also reaches the tokens of people who signed in before it.
func TestProviderChangesAudiencesLater(t *testing.T) {
	idp := newIdP(t)
	idp.Set(func(idp *oidctest.IdP) { idp.RotateRefreshTokens = true })
	p := newProvider(t, groupsSettings(idp))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	for _, aud := range []any{[]any{"silo", "account"}, []any{"another-client", "silo"}, "silo"} {
		idp.Set(func(idp *oidctest.IdP) {
			idp.MutateIDToken = func(c map[string]any) { c["aud"], c["azp"] = aud, "silo" }
		})
		recheck(t, p, account, statusActive)
	}
	leaveGroups(idp, "alice")
	recheck(t, p, account, statusNotPermitted)
}

// A refreshed ID token that names another person, client, issuer or sign-in
// is no outage: Silo would keep the sessions for as long as it arrives. Its
// absolute session age applies instead, and once the provider names the grant
// again, the checks recover without a new sign-in. A token that only fails to
// verify may be fine next time, so it still counts as an outage.
func TestRefreshedIDTokenForAnotherGrant(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(map[string]any)
		want   pluginv1.CheckAccountStatus
	}{
		{"another person", func(c map[string]any) { c["sub"] = "someone-else" }, statusUnsupported},
		{"no person", func(c map[string]any) { delete(c, "sub") }, statusUnsupported},
		{"another audience only", func(c map[string]any) { c["aud"] = "another-client" }, statusUnsupported},
		{"another authorized party", func(c map[string]any) { c["azp"] = "another-client" }, statusUnsupported},
		{"another issuer", func(c map[string]any) { c["iss"] = "https://another.example" }, statusUnsupported},
		{"another sign-in", func(c map[string]any) { c["nonce"] = "unrelated" }, statusUnsupported},
		{"expired", func(c map[string]any) { c["exp"] = 1_700_000_000 }, statusUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := newIdP(t)
			idp.Set(func(idp *oidctest.IdP) { idp.RotateRefreshTokens = true })
			p := newProvider(t, groupsSettings(idp))
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			idToken := parseRefreshFields(account.GetRefreshState()).idToken

			idp.Set(func(idp *oidctest.IdP) { idp.MutateIDToken = tt.mutate })
			for range 2 {
				resp := checkAccount(t, p, account)
				requireStatus(t, resp, tt.want)
				requireRotated(t, account, resp)
				account.RefreshState = resp.GetAccount().GetRefreshState()
				if parseRefreshFields(account.GetRefreshState()).idToken != idToken {
					t.Fatal("a refused ID token replaced the stored one")
				}
			}

			idp.Set(func(idp *oidctest.IdP) { idp.MutateIDToken = nil })
			recheck(t, p, account, statusActive)
			leaveGroups(idp, "alice")
			recheck(t, p, account, statusNotPermitted)
		})
	}
}

// OIDC Core limits sub to 255 ASCII characters, but authentik can send the
// username, and a sub that is the same in the ID token and in userinfo is the
// same person whatever it is made of.
func TestSubjectBeyondTheSpecification(t *testing.T) {
	for _, tt := range []struct {
		name, sub string
		signed    bool
	}{
		{"not ASCII", "jos\u00e9", false},
		{"not ASCII, signed userinfo", "\u5c71\u7530", true},
		{"longer than 255 characters", strings.Repeat("a", 300), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := newIdP(t)
			idp.AddUser("jose", &oidctest.User{Subject: tt.sub, IDTokenClaims: map[string]any{"groups": []any{"silo-users"}}})
			idp.Set(func(idp *oidctest.IdP) { idp.RotateRefreshTokens, idp.SignedUserinfo = true, tt.signed })
			p := newProvider(t, groupsSettings(idp))
			account := signIn(t, p, idp, "jose").account
			requireAccount(t, account)
			if got, want := account.GetExternalSubject(), idp.Issuer+"|"+tt.sub; got != want {
				t.Errorf("external_subject = %q, want %q", got, want)
			}
			recheck(t, p, account, statusActive)
			leaveGroups(idp, "jose")
			recheck(t, p, account, statusNotPermitted)
		})
	}
}

// Salesforce's access tokens contain "!", which RFC 6750 leaves out of its
// syntax for Bearer credentials. Its userinfo endpoint takes them all the same.
func TestAccessTokenBeyondTheBearerSyntax(t *testing.T) {
	idp := newIdP(t)
	idp.Set(func(idp *oidctest.IdP) {
		idp.RotateRefreshTokens = true
		idp.MutateTokenResponse = func(r map[string]any) { r["access_token"] = "00Dxx0000000001!AQEAQ." + r["access_token"].(string) }
		idp.Users["alice"].UserinfoClaims = map[string]any{"name": "From Userinfo"}
	})
	p := newProvider(t, groupsSettings(idp))
	account := signIn(t, p, idp, "alice").account
	requireAccount(t, account)
	if account.GetDisplayName() != "From Userinfo" {
		t.Errorf("display_name = %q, want the one from userinfo", account.GetDisplayName())
	}
	recheck(t, p, account, statusActive)
	leaveGroups(idp, "alice")
	recheck(t, p, account, statusNotPermitted)
}

// Azure AD B2C has no userinfo endpoint unless one is set up, and sends an
// access token only when the scopes name a resource or the client ID. Without
// the endpoint nothing would use it.
func TestNoAccessTokenWithoutUserinfoEndpoint(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"no access token":         func(r map[string]any) { delete(r, "access_token") },
		"no access token or type": func(r map[string]any) { delete(r, "access_token"); delete(r, "token_type") },
		"no type":                 func(r map[string]any) { delete(r, "token_type") },
	} {
		t.Run(name, func(t *testing.T) {
			idp := newIdP(t)
			idp.Set(func(idp *oidctest.IdP) {
				idp.RotateRefreshTokens = true
				idp.MutateDiscovery = func(d map[string]any) { delete(d, "userinfo_endpoint") }
				idp.MutateTokenResponse = mutate
			})
			p := newProvider(t, groupsSettings(idp))
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			recheck(t, p, account, statusActive)
			leaveGroups(idp, "alice")
			recheck(t, p, account, statusNotPermitted)
		})
	}
}

// Keycloak sends "no-cache" with its signing keys and Authelia "no-store". A
// check still loads them only once, before it spends the refresh token. A
// second fetch would cost time the check may not have, and if it failed, the
// check would pass for an outage and hide a lost access.
func TestUncacheableKeysLoadOncePerCheck(t *testing.T) {
	for _, directive := range []string{"no-cache", "no-store"} {
		for _, signed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, signed userinfo %t", directive, signed), func(t *testing.T) {
				idp := newIdP(t)
				idp.Set(func(idp *oidctest.IdP) {
					idp.RotateRefreshTokens, idp.SignedUserinfo = true, signed
					idp.JWKSHeaders = http.Header{"Cache-Control": {directive}}
				})
				p := newProvider(t, groupsSettings(idp))
				account := signIn(t, p, idp, "alice").account
				requireAccount(t, account)
				for range 2 {
					before, _ := idp.Counts()
					recheck(t, p, account, statusActive)
					if after, _ := idp.Counts(); after-before != 1 {
						t.Errorf("a check fetched the signing keys %d times, want 1", after-before)
					}
				}

				leaveGroups(idp, "alice")
				idp.Set(func(idp *oidctest.IdP) {
					// The keys fail once the refresh token is spent.
					idp.MutateTokenResponse = func(map[string]any) { idp.JWKSStatus = http.StatusServiceUnavailable }
				})
				recheck(t, p, account, statusNotPermitted)
			})
		}
	}
}

// A provider can keep returning the same incompatible response after a user
// loses access. Bound the session while the answer is unusable, and keep the
// rotated grant so the first valid answer can still enforce the group rule.
func TestIncompatibleRefreshBoundsSessionUntilRecovery(t *testing.T) {
	for name, change := range map[string]func(*oidctest.IdP){
		"missing token type": func(i *oidctest.IdP) {
			i.MutateTokenResponse = func(r map[string]any) { delete(r, "token_type") }
		},
		"signed userinfo without audience": func(i *oidctest.IdP) {
			i.SignedUserinfo = true
			i.MutateUserinfo = func(c map[string]any) { delete(c, "aud") }
		},
		"changed non-ASCII subject": func(i *oidctest.IdP) {
			i.MutateUserinfo = func(c map[string]any) { c["sub"] = "renée" }
		},
	} {
		t.Run(name, func(t *testing.T) {
			idp := newIdP(t)
			idp.Set(func(i *oidctest.IdP) {
				i.RotateRefreshTokens, i.OmitIDTokenOnRefresh = true, true
				i.Users["alice"].Subject = "josé"
				i.Users["alice"].UserinfoClaims = map[string]any{"groups": []any{"silo-users"}}
			})
			p := newProvider(t, groupsSettings(idp))
			account := signIn(t, p, idp, "alice").account
			requireAccount(t, account)
			idp.Set(func(i *oidctest.IdP) {
				i.Users["alice"].UserinfoClaims["groups"] = []any{}
				change(i)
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
			idp.Set(func(i *oidctest.IdP) {
				i.MutateTokenResponse, i.MutateUserinfo = nil, nil
			})
			recheck(t, p, account, statusNotPermitted)
		})
	}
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
