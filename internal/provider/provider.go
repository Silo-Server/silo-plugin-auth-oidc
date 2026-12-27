// Package provider implements the Silo auth_provider.v1 capability for a
// generic OpenID Connect provider. It returns typed facts about the person
// and applies the configured group rules; Silo owns accounts and sessions.
package provider

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidc"
)

// provider_state and refresh_state field names.
const (
	stateCodeVerifier = "code_verifier"
	stateNonce        = "nonce"
	stateRedirectURI  = "redirect_uri"
	stateState        = "state"
	stateConsent      = "google_consent"

	refreshToken     = "refresh_token"
	refreshExpiresAt = "refresh_expires_at"
	refreshIssuedAt  = "refresh_issued_at"
	refreshGrantedAt = "refresh_granted_at"
	refreshCapAt     = "refresh_cap_at"
	refreshUncertain = "refresh_uncertain"
	refreshIDToken   = "id_token"
	refreshClientID  = "client_id"
	refreshSubject   = "sub"
	refreshNonce     = "grant_nonce"
)

const (
	// minRefreshBudget is the least time left on the caller's deadline for
	// CheckAccount to redeem the refresh token. With less, a rotated token
	// could be spent at the provider and lost with a response the host has
	// stopped waiting for.
	minRefreshBudget = 3 * time.Second
	// responseReserve is kept free before the caller's deadline during and
	// after the refresh, so the answer carrying the rotated state, or the
	// mark that the refresh's outcome is unknown, still reaches the host.
	responseReserve = 1500 * time.Millisecond
	// refreshExpiryMargin treats a refresh token this close to its expiry as
	// expired, so a check does not race the provider's clock.
	refreshExpiryMargin = time.Minute
	// External Google projects in Testing can issue seven-day grants.
	googleTestingLifetime = 7 * 24 * time.Hour
)

// googleRestrictions are the errors with which Google refuses a refresh while
// the account may not use Silo's client. Its token endpoint documents the
// first two: a Workspace administrator's policy, and a Google Cloud project
// limited to one organization. The third is from public reports of a refresh
// refused with "Account restricted".
var googleRestrictions = []string{"admin_policy_enforced", "org_internal", "access_denied"}

// Provider serves AuthProvider and AuthProviderChecks. The zero value is not
// usable; call New.
type Provider struct {
	pluginv1.UnimplementedAuthProviderServer
	pluginv1.UnimplementedAuthProviderChecksServer

	logger *slog.Logger

	// googleIssuer is the issuer that gets Google's handling; empty means
	// oidc.GoogleIssuer. Tests point it at the test provider.
	googleIssuer string

	mu     sync.Mutex
	cfg    Config
	client *oidc.Client
}

var (
	_ pluginv1.AuthProviderServer       = (*Provider)(nil)
	_ pluginv1.AuthProviderChecksServer = (*Provider)(nil)
)

// New returns a provider with an empty configuration.
func New(logger *slog.Logger) *Provider {
	if logger == nil {
		logger = slog.Default()
	}
	p := &Provider{logger: logger}
	p.cfg, _ = p.parseConfig(nil)
	return p
}

// parseConfig is ParseConfig with the provider's Google issuer.
func (p *Provider) parseConfig(entries []*pluginv1.ConfigEntry) (Config, error) {
	cfg, err := ParseConfig(entries)
	cfg.googleIssuer = p.googleIssuer
	return cfg, err
}

// Configure stores the settings from Runtime.Configure. It accepts empty and
// incomplete settings and does no network I/O; problems surface at sign-in
// and in TestConnection.
func (p *Provider) Configure(_ context.Context, entries []*pluginv1.ConfigEntry) error {
	cfg, err := p.parseConfig(entries)
	if err != nil {
		return err
	}
	for _, problem := range cfg.LifetimeProblems() {
		p.logger.Warn("configure: " + problem)
	}
	p.mu.Lock()
	p.cfg = cfg
	p.client = nil
	p.mu.Unlock()
	return nil
}

// current returns the config and a lazily built client. The client and its
// discovery/JWKS caches live until the next Configure or process restart.
func (p *Provider) current() (Config, *oidc.Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if problems := p.cfg.Problems(); len(problems) > 0 {
		return p.cfg, nil, fmt.Errorf("%w: %s", oidc.ErrConfig, strings.Join(problems, " "))
	}
	if p.client == nil {
		client, err := oidc.NewClient(p.cfg.clientSettings())
		if err != nil {
			return p.cfg, nil, err
		}
		p.client = client
	}
	return p.cfg, p.client, nil
}

// Authenticate is the password flow, which an OIDC provider does not offer.
func (p *Provider) Authenticate(context.Context, *pluginv1.AuthenticateRequest) (*pluginv1.AuthenticateResponse, error) {
	return nil, status.Error(codes.Unimplemented, "this provider signs in through the browser only")
}

// InitAuthorize builds the authorization URL with PKCE S256 and a nonce, and
// returns the verifier and nonce as provider_state for ExchangeCode. When
// pushed authorization requests are in use (see usePAR), it pushes the
// parameters to the provider first, and the URL carries only client_id and
// request_uri. A failed push fails the start; it is never retried as a
// browser-URL request.
func (p *Provider) InitAuthorize(ctx context.Context, req *pluginv1.InitAuthorizeRequest) (*pluginv1.InitAuthorizeResponse, error) {
	if req.GetRedirectUri() == "" || req.GetState() == "" {
		return nil, status.Error(codes.InvalidArgument, "redirect_uri and state are required")
	}
	cfg, client, err := p.current()
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	prompt := cfg.Prompt
	if req.GetPrompt() != "" {
		if err := validatePrompt(req.GetPrompt()); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		prompt = req.GetPrompt()
	}
	request, err := cfg.authRequest(prompt, req.GetLinking())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	doc, err := client.Discovery(ctx)
	if err != nil {
		return nil, grpcError(err)
	}
	verifier, err := oidc.RandomToken(32)
	if err != nil {
		return nil, status.Error(codes.Internal, "generate PKCE verifier")
	}
	nonce, err := oidc.RandomToken(32)
	if err != nil {
		return nil, status.Error(codes.Internal, "generate nonce")
	}
	request.RedirectURI = req.GetRedirectUri()
	request.State = req.GetState()
	request.Nonce = nonce
	request.CodeChallenge = oidc.S256Challenge(verifier)
	request.LoginHint = req.GetLoginHint()
	par, err := usePAR(cfg, doc)
	if err != nil {
		return nil, grpcError(err)
	}
	var authorizeURL string
	if par {
		authorizeURL, err = client.PushAuthorization(ctx, doc, request)
		if err != nil {
			return nil, parError(err)
		}
	} else {
		authorizeURL, err = client.AuthCodeURL(doc, request)
		if err != nil {
			return nil, grpcError(err)
		}
	}
	state := map[string]any{
		stateCodeVerifier: verifier,
		stateNonce:        nonce,
		stateRedirectURI:  req.GetRedirectUri(),
		stateState:        req.GetState(),
	}
	if cfg.googleOffline() && slices.Contains(strings.Fields(request.Prompt), "consent") {
		state[stateConsent] = true
	}
	providerState, err := structpb.NewStruct(state)
	if err != nil {
		return nil, status.Error(codes.Internal, "encode provider state")
	}
	return &pluginv1.InitAuthorizeResponse{AuthorizeUrl: authorizeURL, ProviderState: providerState}, nil
}

// authRequest applies the same scopes and prompt rules to both sign-in
// transports and the connection test's pushed request.
func (c Config) authRequest(prompt string, linking bool) (oidc.AuthRequest, error) {
	request := oidc.AuthRequest{Scopes: c.RequestedScopes(), Prompt: prompt}
	if !c.isGoogle() {
		return request, nil
	}
	if problems := c.googleScopeProblems(request.Scopes); len(problems) > 0 {
		return oidc.AuthRequest{}, errors.New(strings.Join(problems, " "))
	}
	if c.googleOffline() {
		request.AccessType = "offline"
	}
	var err error
	request.Prompt, err = c.googlePrompt(prompt, linking)
	return request, err
}

// googlePrompt builds Google's prompt parameter. Google documents the values
// none, consent and select_account, and cannot be asked to make a signed-in
// person log in again. A linking sign-in and the login prompt therefore ask
// for Google's account picker, the nearest thing Google offers, so the
// person picks the account instead of Google reusing its session silently.
// https://developers.google.com/identity/openid-connect/openid-connect
// https://developers.google.com/identity/siwg/security-bundle
func (c Config) googlePrompt(prompt string, linking bool) (string, error) {
	values := strings.Fields(prompt)
	if slices.Contains(values, "none") {
		if linking {
			return "", errors.New("linking a Google account requires an interactive sign-in")
		}
		return "none", nil
	}
	if slices.Contains(values, "create") {
		return "", errors.New("the create prompt is not supported by Google")
	}
	var prompts []string
	if linking || slices.Contains(values, "login") || slices.Contains(values, "select_account") {
		prompts = append(prompts, "select_account")
	}
	// Let Google ask for missing grants on ordinary sign-ins. A link has
	// no stored token, even if a previous link already granted consent.
	if slices.Contains(values, "consent") || (c.googleOffline() && (linking || slices.Contains(strings.Fields(c.Prompt), "consent"))) {
		prompts = append(prompts, "consent")
	}
	return strings.Join(prompts, " "), nil
}

// usePAR decides whether a sign-in pushes its authorization request. It
// depends only on the setting and whether discovery has a PAR endpoint;
// require_pushed_authorization_requests is for the connection test alone.
// Always without an endpoint is a settings error.
func usePAR(cfg Config, doc *oidc.Discovery) (bool, error) {
	advertised := doc.PushedAuthorizationRequestEndpoint != ""
	switch cfg.PushedAuthorization {
	case PARNever:
		return false, nil
	case PARAlways:
		if !advertised {
			return false, fmt.Errorf("%w: %s is set to Always, but the provider's discovery document has no pushed_authorization_request_endpoint",
				oidc.ErrConfig, labelPAR)
		}
		return true, nil
	default:
		return advertised, nil
	}
}

// parError maps a failed push to the InitAuthorize answer: Unavailable for a
// provider that could not be reached or answered 5xx or 429, otherwise
// FailedPrecondition naming the setting. The oidc errors carry the status and
// a known error code but no text from the answer, which may echo request
// values; the host logs this error.
func parError(err error) error {
	if errors.Is(err, oidc.ErrUnavailable) {
		return status.Error(codes.Unavailable, err.Error())
	}
	return status.Error(codes.FailedPrecondition, fmt.Sprintf(
		"%v; check %s and %s under Provider connection, or set %s to Never to sign in without them",
		err, labelPAR, labelClientAuth, labelPAR))
}

// ExchangeCode redeems the code, validates the ID token, merges userinfo, and
// applies the group rules.
func (p *Provider) ExchangeCode(ctx context.Context, req *pluginv1.ExchangeCodeRequest) (*pluginv1.AuthenticateResponse, error) {
	stateFields := req.GetProviderState().GetFields()
	verifier := stateFields[stateCodeVerifier].GetStringValue()
	nonce := stateFields[stateNonce].GetStringValue()
	if verifier == "" || nonce == "" {
		return nil, status.Error(codes.InvalidArgument, "provider_state has no PKCE verifier or nonce")
	}
	redirectURI := stateFields[stateRedirectURI].GetStringValue()
	if redirectURI == "" {
		redirectURI = req.GetRedirectUri()
	} else if req.GetRedirectUri() != "" && req.GetRedirectUri() != redirectURI {
		return nil, status.Error(codes.InvalidArgument, "redirect_uri differs from the authorization request")
	}
	if expected := stateFields[stateState].GetStringValue(); expected != "" && req.GetState() != "" &&
		subtle.ConstantTimeCompare([]byte(expected), []byte(req.GetState())) != 1 {
		return deny(pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, "state does not match the authorization request"), nil
	}
	if req.GetCode() == "" {
		return deny(pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, "the callback has no authorization code"), nil
	}

	cfg, client, err := p.current()
	if err != nil {
		return deny(pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE, err.Error()), nil
	}
	requested := time.Now()
	token, err := client.Exchange(ctx, req.GetCode(), redirectURI, verifier)
	if err != nil {
		return p.denyFor("code exchange", err), nil
	}
	idClaims, keys, err := client.VerifyIDTokenAndKeys(ctx, token.IDToken, oidc.Expectations{Nonce: nonce, CheckNonce: true})
	if err != nil {
		return p.denyFor("id_token", err), nil
	}
	sub, _ := idClaims["sub"].(string)
	claims, err := cfg.withUserInfo(ctx, client, token.AccessToken, sub, idClaims, keys)
	if err != nil {
		return p.denyFor("userinfo", err), nil
	}
	account, err := buildAccount(cfg, claims, true)
	if errors.Is(err, errInvalidGoogleDomain) {
		return deny(pluginv1.AuthDenial_AUTH_DENIAL_NOT_PERMITTED, err.Error()), nil
	}
	if errors.Is(err, errNotPermitted) {
		return deny(pluginv1.AuthDenial_AUTH_DENIAL_NOT_PERMITTED, "the account is not in an allowed group"), nil
	}
	if err != nil {
		return deny(pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE, err.Error()), nil
	}
	if cfg.googleOffline() && token.RefreshToken == "" && !stateFields[stateConsent].GetBoolValue() {
		// On an ordinary repeat sign-in Google may omit an existing token.
		// Preserve it. After explicit re-consent, replace the old grant even
		// if the new grant lacks a refresh token.
		p.logger.Debug("sign-in: Google returned no refresh token; whatever refresh state Silo holds for the account is left as it is")
		return account, nil
	}
	state := refreshFields{idToken: token.IDToken, sub: sub, clientID: cfg.ClientID}
	if keepRefreshToken(cfg, token) {
		state.refresh = token.RefreshToken
		state.expiresAt = refreshExpiry(cfg, token, time.Now())
		state.issuedAt = requested
		state.grantedAt = requested
		state.rememberGoogleCap(cfg)
	} else if token.RefreshToken != "" {
		p.logger.Debug("sign-in: refresh token not kept; offline access was not requested or not granted")
	}
	refreshState, err := state.toStruct()
	if err != nil {
		return nil, status.Error(codes.Internal, "encode refresh state")
	}
	account.RefreshState = refreshState
	return account, nil
}

// withUserInfo fetches userinfo when the provider has an endpoint and merges
// it over the ID token claims. keys belong to this sign-in or check only.
func (c Config) withUserInfo(ctx context.Context, client *oidc.Client, accessToken, sub string, idClaims map[string]any, keys *oidc.KeySet) (map[string]any, error) {
	userinfo, err := client.UserInfo(ctx, accessToken, sub, keys)
	if err != nil {
		return nil, err
	}
	if c.isGoogle() {
		// Only the verified ID token can establish a hosted domain. This
		// also prevents userinfo supplying hd when a refresh omits the token.
		delete(userinfo, "hd")
	}
	return mergeClaims(idClaims, userinfo), nil
}

// CheckAccount refreshes the stored refresh token and re-applies the group
// rules. Without a usable refresh token it answers UNSUPPORTED, so the host
// falls back to its absolute session age. A refused refresh token is
// NOT_PERMITTED only while it is known to be inside its lifetime; see
// refreshRefused.
func (p *Provider) CheckAccount(ctx context.Context, req *pluginv1.CheckAccountRequest) (*pluginv1.CheckAccountResponse, error) {
	stored := parseRefreshFields(req.GetRefreshState())
	if stored.refresh == "" {
		return checkStatus(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED, nil), nil
	}
	// The host protects refresh_state at rest. Read the previously verified
	// ID token only to identify the grant, never to refresh profile data.
	idClaims := stored.grantClaims()
	sub, _ := idClaims["sub"].(string)
	if stored.sub == "" {
		stored.sub = sub
	}
	if stored.sub == "" {
		return checkStatus(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED, nil), nil
	}
	if sub != "" && sub != stored.sub {
		p.logger.Warn("account check skipped: the stored refresh state and its stored ID token name different subjects;" +
			" the account is checked again after a sign-in that brings a new refresh token")
		return checkStatus(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED, nil), nil
	}
	// An expired refresh token would be refused with invalid_grant, which
	// reads as a revocation. When the provider told us the lifetime, answer
	// that the account cannot be checked instead, and drop the token so later
	// checks stop without presenting it.
	if !stored.expiresAt.IsZero() && !time.Now().Add(refreshExpiryMargin).Before(stored.expiresAt) {
		p.logger.Info("account check skipped: the stored refresh token has expired")
		return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED, nil, stored.withoutRefresh())
	}

	cfg, client, err := p.current()
	if err != nil && !cfg.grantOwnerChanged(idClaims, stored.clientID) {
		p.logger.Warn("account check skipped: configuration incomplete", "error", err)
		return p.checkNotRedeemed(cfg, idClaims, stored)
	}
	// A known issuer or client change still bounds session age when another
	// setting failed validation. A nil state keeps a rotating provider's
	// outcome unknown.
	if err != nil || sub == "" || !cfg.ownsGrant(idClaims, stored.clientID) {
		p.logger.Warn("account check skipped: " + cfg.grantMismatch(idClaims, stored.clientID))
		if cfg.issuedByGoogle(idClaims) {
			return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED, nil, stored)
		}
		return checkStatus(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED, nil), nil
	}
	// Include grants saved before the per-grant cap was recorded.
	stored.rememberGoogleCap(cfg)
	// Discovery and the signing keys load before the budget check. On a cold
	// cache, after a restart or a settings change, a slow provider would
	// otherwise use up the budget before the refresh grant, and a rotated
	// token would be spent with too little time left to hand it back. With
	// Google the load itself stops early enough for the answer, which hands
	// the state back, to reach the host; a load cut short there caches
	// nothing and starts again at the next check. Another provider's answer
	// to a failed load carries no state, so there the load may use the whole
	// deadline, and what it fetched stays cached for the next check.
	loadCtx, cancelLoad := ctx, context.CancelFunc(func() {})
	if cfg.isGoogle() {
		loadCtx, cancelLoad = withResponseReserve(ctx)
	}
	keys, err := client.Prepare(loadCtx)
	cancelLoad()
	if err != nil {
		p.logger.Warn("account check skipped: provider metadata unavailable", "error", err)
		return p.checkNotRedeemed(cfg, idClaims, stored)
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < minRefreshBudget {
		p.logger.Warn("account check skipped: too little time left to redeem the refresh token")
		return p.checkNotRedeemed(cfg, idClaims, stored)
	}
	// The grant and every call after it stop early enough for the answer,
	// which may carry a rotated token, to reach the host.
	ctx, cancel := withResponseReserve(ctx)
	defer cancel()
	requested := time.Now()
	token, err := client.Refresh(ctx, stored.refresh)
	if err != nil && token == nil {
		var tokenErr *oidc.OAuthError
		if !errors.As(err, &tokenErr) {
			// The request may have reached the provider, which may have
			// rotated the token and lost the answer. Keep the stored token,
			// but mark it so a later refusal is not read as a revocation.
			p.logger.Warn("account check: refresh failed with an unknown outcome", "error", err)
			uncertain := stored
			uncertain.uncertain = true
			return p.checkWithState(checkFailureStatus(err), nil, uncertain)
		}
		if cfg.isGoogle() && tokenErr.ReauthRequired {
			// A Cloud session policy requires a fresh authorization. The
			// old grant cannot satisfy it, even inside its token lifetime.
			p.logger.Info("account check: Google requires reauthentication; dropping the refresh token instead of treating it as revoked")
			return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED, nil, stored.withoutRefresh())
		}
		if tokenErr.Code == "invalid_grant" {
			// The token is dead either way. Dropping it stops later checks
			// from presenting it again and from judging the old refusal by
			// a lifetime setting entered afterwards.
			return p.checkWithState(p.refreshRefused(cfg, stored), nil, stored.withoutRefresh())
		}
		if cfg.isGoogle() && slices.Contains(googleRestrictions, tokenErr.Code) {
			// As an outage this would let the sessions slide for as long as
			// the restriction stands. The token is kept in case it is lifted.
			p.logger.Warn("account check: Google does not let the account use Silo's client; the account cannot be checked while that lasts", "error", err)
			return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED, nil, stored)
		}
		p.logger.Warn("account check: refresh failed", "error", err)
		return p.checkNotRedeemed(cfg, idClaims, stored)
	}

	// The refresh token was redeemed. From here on every answer carries the
	// rotated state, so the host never presents a spent token again.
	state := stored
	state.uncertain = false
	if token.RefreshToken != "" {
		if token.RefreshToken != stored.refresh {
			// A token handed back unchanged keeps its original issue time,
			// so a fixed lifetime is not stretched. The grant time never
			// changes: an absolute lifetime counts from sign-in.
			state.issuedAt = requested
		}
		state.refresh = token.RefreshToken
		state.expiresAt = refreshExpiry(cfg, token, time.Now())
	}
	if err != nil {
		// The provider took the refresh token but sent nothing usable. Save a
		// replacement without confirming the account or changing its hint.
		// Without one the stored token is still the current one (RFC 6749
		// section 6), so a later refusal can still count as a revocation.
		p.logger.Warn("account check: unusable refresh response", "error", err)
		return p.checkWithState(checkFailureStatus(err), nil, state)
	}
	if cfg.isGoogle() {
		// Google may end a refresh token after six months without use and
		// does not rotate them: its reference says that a refresh token comes
		// only with the initial code exchange. Counting Refresh token lifetime
		// from the last successful refresh keeps a refusal inside it a
		// revocation for as long as the account is re-checked. An answer
		// without an access token is no successful refresh, whatever its
		// status, so it neither restarts that clock nor clears the cap.
		state.issuedAt = requested
		// A grant may predate a scope reduction. Even if it outlived a
		// shorter configured cap, it can still expire at the Testing limit.
		if !state.capAt.IsZero() && !requested.Before(state.capAt) &&
			!requested.Before(state.grantedAt.Add(googleTestingLifetime)) {
			state.capAt = time.Time{}
		}
	}

	// Only the identity claims may be reused when the refresh omits an
	// ID token. Keep the canonical Google issuer for either accepted form.
	claims := map[string]any{"iss": cfg.Issuer, "sub": stored.sub}
	for _, name := range []string{"tid", "oid"} {
		if value, ok := idClaims[name]; ok {
			claims[name] = value
		}
	}
	freshIDToken := token.IDToken != ""
	if freshIDToken {
		expect := state.refreshExpectations(idClaims)
		expect.Keys = keys
		verified, verifiedKeys, err := client.VerifyIDTokenAndKeys(ctx, token.IDToken, expect)
		if err != nil {
			p.logger.Warn("account check: refreshed id_token rejected", "error", err)
			return p.checkWithState(checkFailureStatus(err), nil, state)
		}
		claims = verified
		keys = verifiedKeys
		state.idToken = token.IDToken
	}
	claims, err = cfg.withUserInfo(ctx, client, token.AccessToken, stored.sub, claims, keys)
	if err != nil {
		if errors.Is(err, oidc.ErrSubjectMismatch) {
			p.logger.Warn("account check: userinfo subject mismatch", "error", err)
			return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED, nil, state)
		}
		p.logger.Warn("account check: userinfo failed", "error", err)
		return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE, nil, state)
	}
	if !freshIDToken && cfg.hasGroupRules() {
		if _, ok := lookupClaim(claims, cfg.GroupsClaim); !ok {
			// Groups rode on the sign-in ID token and the refresh brought
			// neither a new one nor groups in userinfo: the rules cannot be
			// re-applied.
			p.logger.Warn("account check: the refresh returned no groups claim; group rules cannot be re-checked",
				"groups_claim", cfg.GroupsClaim)
			return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED, nil, state)
		}
	}
	account, err := buildAccount(cfg, claims, freshIDToken)
	if errors.Is(err, errInvalidGoogleDomain) {
		p.logger.Warn("account check: cannot re-check the Google domain", "error", err)
		return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED, nil, state)
	}
	if errors.Is(err, errNotPermitted) {
		return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED, nil, state)
	}
	if err != nil {
		p.logger.Warn("account check: claims unusable", "error", err)
		return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE, nil, state)
	}
	if want := req.GetExternalSubject(); want != "" && account.GetExternalSubject() != want {
		p.logger.Warn("account check: account key changed; was the account key setting changed?")
		return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED, nil, state)
	}
	if req.GetGroupMembershipRequired() && account.GetGroupMembership() == nil {
		// Silo acts on this account's groups, and neither a fresh ID token
		// nor userinfo carried a usable groups claim. ACTIVE would keep the
		// sessions sliding while Silo can't confirm the groups.
		p.logger.Warn("account check: the refresh returned no usable groups claim; Silo needs the account's groups",
			"groups_claim", cfg.GroupsClaim)
		return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED, nil, state)
	}
	return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE, account, state)
}

// checkFailureStatus bounds session age when the provider's response cannot
// be used for this grant. Treating that as an outage would let sessions slide
// indefinitely. Network errors and transient verification failures can retry.
func checkFailureStatus(err error) pluginv1.CheckAccountStatus {
	if errors.Is(err, oidc.ErrIncompatibleResponse) || errors.Is(err, oidc.ErrOtherGrant) {
		return pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED
	}
	return pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE
}

// refreshRefused maps an invalid_grant answer to the refresh grant. Providers
// give that answer for an expired token and a revoked one alike, so it counts
// as a revocation only while the token is known to be inside its lifetime:
// by the provider's hint, or else by the Refresh token lifetime setting.
// Otherwise the account cannot be checked, and the host falls back to its
// absolute session age instead of signing the person out.
func (p *Provider) refreshRefused(cfg Config, stored refreshFields) pluginv1.CheckAccountStatus {
	now := time.Now()
	switch {
	case stored.uncertain && !cfg.isGoogle():
		// An earlier refresh may have spent this token at the provider. With
		// Google this is taken not to happen: Google documents no rotation,
		// so a lost answer is taken to leave the stored token valid. If
		// Google did rotate, a refusal after a lost answer would sign the
		// person out.
		p.logger.Info("account check: provider refused a refresh token that an earlier, unanswered refresh may have spent; treating it as expired")
		return pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED
	case cfg.isGoogle() && !stored.capAt.IsZero() && !now.Add(refreshExpiryMargin).Before(stored.capAt):
		p.logger.Info("account check: Google refused a refresh token past its recorded absolute lifetime; treating it as expired")
		return pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED
	case cfg.RefreshTokenMaxLifetime > 0 && !stored.grantedAt.IsZero() &&
		!now.Add(refreshExpiryMargin).Before(stored.grantedAt.Add(cfg.RefreshTokenMaxLifetime)):
		p.logger.Info("account check: provider refused a refresh token past the configured refresh token absolute lifetime; treating it as expired",
			"absolute_lifetime", cfg.RefreshTokenMaxLifetime)
		return pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED
	case !stored.expiresAt.IsZero():
		// CheckAccount skips tokens past the hint, so this one was still valid.
		p.logger.Info("account check: provider refused a refresh token that had not expired; treating it as revoked")
		return pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED
	case cfg.RefreshTokenLifetime > 0:
		// A state with no recorded issue time cannot be placed inside the
		// lifetime, so it counts as expired.
		if !stored.issuedAt.IsZero() && now.Add(refreshExpiryMargin).Before(stored.issuedAt.Add(cfg.RefreshTokenLifetime)) {
			p.logger.Info("account check: provider refused a refresh token inside the configured refresh token lifetime; treating it as revoked",
				"lifetime", cfg.RefreshTokenLifetime)
			return pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED
		}
		p.logger.Info("account check: provider refused a refresh token not known to be inside the configured refresh token lifetime; treating it as expired",
			"lifetime", cfg.RefreshTokenLifetime)
		return pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED
	default:
		p.logger.Warn("account check: provider refused the refresh token, but it reports no refresh-token lifetime, " +
			"so an expired token cannot be told from a revoked one and the account is not signed out; " +
			"to detect revocations, set Refresh token lifetime under Provider connection to the provider's refresh-token lifetime")
		return pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNSUPPORTED
	}
}

// withResponseReserve ends ctx responseReserve before the caller's deadline.
func withResponseReserve(ctx context.Context) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok {
		return context.WithDeadline(ctx, deadline.Add(-responseReserve))
	}
	return context.WithCancel(ctx)
}

func (p *Provider) checkWithState(
	checkStatusValue pluginv1.CheckAccountStatus,
	account *pluginv1.AuthenticateResponse,
	fields refreshFields,
) (*pluginv1.CheckAccountResponse, error) {
	state, err := fields.toStruct()
	if err != nil {
		return nil, status.Error(codes.Internal, "encode refresh state")
	}
	if account == nil {
		account = &pluginv1.AuthenticateResponse{}
	}
	account.RefreshState = state
	return checkStatus(checkStatusValue, account), nil
}

// checkNotRedeemed answers UNAVAILABLE for a check that did not redeem the
// stored refresh token. Silo does not know a check's outcome until an answer
// settles it, and counts the next refusal as unsupported until then; an answer
// with a refresh_state settles it. Google does not rotate refresh tokens, so a
// stored token from Google is still the current one, and handing it back keeps
// an outage from hiding a revocation that follows it. Another provider may
// have rotated the token in an earlier check whose answer Silo lost, which the
// plugin cannot see, so there the outcome stays open.
func (p *Provider) checkNotRedeemed(cfg Config, idClaims map[string]any, stored refreshFields) (*pluginv1.CheckAccountResponse, error) {
	if !cfg.issuedByGoogle(idClaims) {
		return checkStatus(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE, nil), nil
	}
	return p.checkWithState(pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE, nil, stored)
}

// EndSessionUrl returns the provider's end_session_endpoint with
// id_token_hint and post_logout_redirect_uri, or "" when provider logout is
// off or the provider has no endpoint.
func (p *Provider) EndSessionUrl(ctx context.Context, req *pluginv1.AuthEndSessionUrlRequest) (*pluginv1.AuthEndSessionUrlResponse, error) {
	cfg, client, err := p.current()
	if err != nil || !cfg.ProviderLogout {
		return &pluginv1.AuthEndSessionUrlResponse{}, nil
	}
	doc, err := client.Discovery(ctx)
	if err != nil {
		return nil, grpcError(err)
	}
	if doc.EndSessionEndpoint == "" {
		return &pluginv1.AuthEndSessionUrlResponse{}, nil
	}
	endpoint, err := url.Parse(doc.EndSessionEndpoint)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "provider end_session_endpoint is not a URL")
	}
	query := endpoint.Query()
	query.Set("client_id", cfg.ClientID)
	stored := parseRefreshFields(req.GetRefreshState())
	if stored.idToken != "" {
		// An installation can be repointed while an old identity is still
		// linked. Do not pass its ID token to the replacement provider.
		claims := stored.grantClaims()
		if cfg.ownsGrant(claims, stored.clientID) {
			query.Set("id_token_hint", stored.idToken)
		}
	}
	if redirect := req.GetPostLogoutRedirectUri(); redirect != "" {
		query.Set("post_logout_redirect_uri", redirect)
	}
	endpoint.RawQuery = query.Encode()
	return &pluginv1.AuthEndSessionUrlResponse{Url: endpoint.String()}, nil
}

// denyFor maps a protocol error to a denial and logs the detail.
func (p *Provider) denyFor(stage string, err error) *pluginv1.AuthenticateResponse {
	detail := stage + ": " + err.Error()
	var tokenErr *oidc.OAuthError
	switch {
	case errors.As(err, &tokenErr) && tokenErr.Code == "invalid_grant":
		return deny(pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, detail)
	case errors.Is(err, oidc.ErrInvalidToken):
		p.logger.Warn("sign-in refused: token validation failed", "stage", stage, "error", err)
		return deny(pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, detail)
	default:
		p.logger.Warn("sign-in failed: provider unavailable or misconfigured", "stage", stage, "error", err)
		return deny(pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE, detail)
	}
}

func deny(denial pluginv1.AuthDenial, detail string) *pluginv1.AuthenticateResponse {
	return &pluginv1.AuthenticateResponse{Denial: denial, DenialDetail: detail}
}

func checkStatus(value pluginv1.CheckAccountStatus, account *pluginv1.AuthenticateResponse) *pluginv1.CheckAccountResponse {
	return &pluginv1.CheckAccountResponse{Status: value, Account: account}
}

func grpcError(err error) error {
	switch {
	case errors.Is(err, oidc.ErrUnavailable):
		return status.Error(codes.Unavailable, err.Error())
	case errors.Is(err, oidc.ErrConfig):
		return status.Error(codes.FailedPrecondition, err.Error())
	default:
		return status.Error(codes.Internal, err.Error())
	}
}

// refreshExpiry returns when the response's refresh token expires: from the
// provider's hint (refresh_expires_in or a JWT exp), or with Google's method
// from Google's refresh_token_expires_in, sent when the token has a fixed end.
// Another issuer's field of that name is not read: its meaning there is
// unknown, and as a lifetime it would turn refusals into revocations.
// Callers pass only responses that carry a refresh token.
func refreshExpiry(cfg Config, token *oidc.TokenResponse, now time.Time) time.Time {
	if at := token.RefreshExpiry(now); !at.IsZero() {
		return at
	}
	if seconds := int64(token.RefreshTokenExpiresIn); cfg.isGoogle() && seconds > 0 && seconds <= int64(googleMaxExpiryHint/time.Second) {
		return now.Add(time.Duration(seconds) * time.Second)
	}
	return time.Time{}
}

// googleMaxExpiryHint is the longest refresh_token_expires_in read as a
// lifetime. Google sends the field for tokens with a fixed end, 180 days at
// most in its documentation. A larger value counts as no hint; from 292 years
// on, the conversion to a duration would wrap and could store an expiry in
// the past.
const googleMaxExpiryHint = 10 * 365 * 24 * time.Hour

// keepRefreshToken reports whether a sign-in's refresh token may be used for
// re-checks: only when offline access was requested and not refused. Without
// offline_access many providers (Keycloak, Kanidm) issue a refresh token tied
// to the browser session, which the provider refuses once that session ends;
// the refusal would read as a revocation. Google does not list
// offline_access and documents refresh tokens only for access_type=offline,
// so with Google's method any refresh token it returns is kept.
func keepRefreshToken(cfg Config, token *oidc.TokenResponse) bool {
	if token.RefreshToken == "" || !cfg.RequestOfflineAccess {
		return false
	}
	return cfg.isGoogle() || token.GrantsScope("offline_access")
}

// refreshFields is the refresh_state: the refresh token, its expiry hint
// (when there is one), when it was issued, when the sign-in first granted a
// refresh token, any recorded Google absolute cap, whether an earlier refresh
// ended with an unknown outcome, the ID token for the end-session hint, and
// the original client ID and subject. A state without refresh_token replaces an
// older one, so CheckAccount then answers UNSUPPORTED instead of presenting a
// stale token; a refused or expired token is cleared that way. An ordinary
// Google sign-in without a new refresh token sends no state, keeping the
// stored one.
type refreshFields struct {
	refresh   string
	expiresAt time.Time
	issuedAt  time.Time
	grantedAt time.Time
	capAt     time.Time
	uncertain bool
	idToken   string
	clientID  string
	sub       string
	nonce     string
}

// grantClaims reads the previously verified ID token from host-protected
// state. Recover a legacy grant's client before a refresh changes its aud.
func (f *refreshFields) grantClaims() map[string]any {
	claims, _ := oidc.UnverifiedClaims(f.idToken)
	if f.clientID == "" {
		f.clientID = oidc.LegacyClientID(claims)
	}
	return claims
}

// refreshExpectations keeps the sign-in nonce, which a refreshed ID token can
// omit, before that token replaces the stored one. This also upgrades older
// states whose stored ID token still has it.
func (f *refreshFields) refreshExpectations(previous map[string]any) oidc.Expectations {
	if f.nonce == "" {
		f.nonce, _ = previous["nonce"].(string)
	}
	return oidc.Expectations{Subject: f.sub, Nonce: f.nonce}
}

// rememberGoogleCap keeps the absolute lifetime that applied to an existing
// grant when the operator clears the setting after publishing a Testing
// project. Unlike a provider expiry hint this only classifies refusals.
func (f *refreshFields) rememberGoogleCap(cfg Config) {
	if cfg.isGoogle() && cfg.RefreshTokenMaxLifetime > 0 && !f.grantedAt.IsZero() {
		capAt := f.grantedAt.Add(cfg.RefreshTokenMaxLifetime)
		if f.capAt.IsZero() || capAt.Before(f.capAt) {
			f.capAt = capAt
		}
	}
}

// withoutRefresh drops the refresh token and what describes it, keeping the
// ID token and its client binding for the end-session hint, and sub.
func (f refreshFields) withoutRefresh() refreshFields {
	return refreshFields{idToken: f.idToken, clientID: f.clientID, sub: f.sub}
}

func parseRefreshFields(state *structpb.Struct) refreshFields {
	fields := state.GetFields()
	return refreshFields{
		refresh:   fields[refreshToken].GetStringValue(),
		expiresAt: unixField(fields[refreshExpiresAt]),
		issuedAt:  unixField(fields[refreshIssuedAt]),
		grantedAt: unixField(fields[refreshGrantedAt]),
		capAt:     unixField(fields[refreshCapAt]),
		uncertain: fields[refreshUncertain].GetBoolValue(),
		idToken:   fields[refreshIDToken].GetStringValue(),
		clientID:  fields[refreshClientID].GetStringValue(),
		sub:       fields[refreshSubject].GetStringValue(),
		nonce:     fields[refreshNonce].GetStringValue(),
	}
}

func unixField(value *structpb.Value) time.Time {
	if seconds := value.GetNumberValue(); seconds > 0 {
		return time.Unix(int64(seconds), 0)
	}
	return time.Time{}
}

func (f refreshFields) toStruct() (*structpb.Struct, error) {
	fields := map[string]any{}
	if f.refresh != "" {
		fields[refreshToken] = f.refresh
		if f.nonce != "" {
			fields[refreshNonce] = f.nonce
		}
		for name, at := range map[string]time.Time{
			refreshExpiresAt: f.expiresAt, refreshIssuedAt: f.issuedAt, refreshGrantedAt: f.grantedAt, refreshCapAt: f.capAt,
		} {
			if !at.IsZero() {
				fields[name] = float64(at.Unix())
			}
		}
		if f.uncertain {
			fields[refreshUncertain] = true
		}
	}
	if f.idToken != "" {
		fields[refreshIDToken] = f.idToken
	}
	if f.clientID != "" {
		fields[refreshClientID] = f.clientID
	}
	if f.sub != "" {
		fields[refreshSubject] = f.sub
	}
	return structpb.NewStruct(fields)
}
