package provider

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"

	"github.com/Silo-Server/silo-plugin-auth-oidc/internal/oidc"
)

// Global config keys and their fields. They must match manifest.json. The
// host reads the button label and icon keys itself; the plugin ignores them.
const (
	keyConnection = "connection"
	keyClaims     = "claims"
	keyAccess     = "access"
)

// Subject modes.
const (
	SubjectAuto     = "auto"
	SubjectStandard = "standard"
	SubjectEntra    = "entra"
)

// Pushed authorization request modes, the values of
// connection.pushed_authorization. Blank reads as PARWhenSupported. They are
// stored per installation, so they must never change.
const (
	PARWhenSupported = "when_supported"
	PARAlways        = "always"
	PARNever         = "never"
)

// PARModes lists the pushed authorization request modes in the order
// manifest.json offers them.
var PARModes = []string{PARWhenSupported, PARAlways, PARNever}

// Admin form labels of connection.pushed_authorization and
// connection.token_endpoint_auth_method, as messages name them.
const (
	labelPAR        = "Pushed authorization requests"
	labelClientAuth = "Client authentication"
)

// Default claim names.
const (
	defaultScopes           = "openid profile email"
	defaultUsernameClaim    = "preferred_username"
	defaultEmailClaim       = "email"
	defaultDisplayNameClaim = "name"
	defaultGroupsClaim      = "groups"
	defaultPictureClaim     = "picture"
)

// promptValues are the OIDC prompt values the plugin passes through.
var promptValues = []string{"none", "login", "consent", "select_account", "create"}

// Config is the plugin's parsed global configuration.
type Config struct {
	Issuer          string
	ClientID        string
	ClientSecret    string
	TokenAuthMethod string
	// PushedAuthorization is one of PARModes. Blank reads as PARWhenSupported.
	PushedAuthorization  string
	Scopes               []string
	RequestGroupsScope   bool
	RequestOfflineAccess bool
	Prompt               string
	ProviderLogout       bool
	CAPEM                string
	AllowHS256           bool
	// RefreshTokenLifetime is the provider's per-token (sliding or idle)
	// refresh-token lifetime as the operator entered it, or zero when
	// unknown. It tells an expired refresh token from a revoked one when the
	// provider reports no lifetime.
	RefreshTokenLifetime time.Duration
	// RefreshTokenMaxLifetime is the provider's absolute cap counted from
	// sign-in, however often the token rotates, or zero when there is none
	// or it is unknown. A refusal past it counts as expiry.
	RefreshTokenMaxLifetime time.Duration
	// lifetimeInputs are the lifetime settings as entered, by label, for
	// LifetimeProblems. An unreadable lifetime counts as unknown and never
	// blocks sign-in.
	lifetimeInputs map[string]string

	UsernameClaim    string
	EmailClaim       string
	DisplayNameClaim string
	GroupsClaim      string
	PictureClaim     string
	SubjectMode      string

	AllowedGroups []string
	AdminGroups   []string

	// googleIssuer is the issuer that gets Google's handling; empty means
	// oidc.GoogleIssuer. Only tests set another, through Provider.
	googleIssuer string
}

// ParseConfig reads Configure or TestConnection entries. Missing keys take
// their defaults; it fails only on values of the wrong type.
func ParseConfig(entries []*pluginv1.ConfigEntry) (Config, error) {
	values := make(map[string]map[string]any, len(entries))
	for _, entry := range entries {
		if entry == nil || entry.GetKey() == "" {
			continue
		}
		values[entry.GetKey()] = entry.GetValue().AsMap()
	}
	var cfg Config
	var err error
	read := func(key, field string, target *string) {
		if err != nil {
			return
		}
		*target, err = stringField(values[key], key, field)
	}
	readBool := func(key, field string, target *bool) {
		if err != nil {
			return
		}
		*target, err = boolField(values[key], key, field)
	}
	readList := func(key, field string, target *[]string) {
		if err != nil {
			return
		}
		*target, err = listField(values[key], key, field)
	}

	read(keyConnection, "issuer_url", &cfg.Issuer)
	read(keyConnection, "client_id", &cfg.ClientID)
	read(keyConnection, "client_secret", &cfg.ClientSecret)
	read(keyConnection, "token_endpoint_auth_method", &cfg.TokenAuthMethod)
	read(keyConnection, "pushed_authorization", &cfg.PushedAuthorization)
	var scopes string
	read(keyConnection, "scopes", &scopes)
	readBool(keyConnection, "request_groups_scope", &cfg.RequestGroupsScope)
	readBool(keyConnection, "request_offline_access", &cfg.RequestOfflineAccess)
	read(keyConnection, "prompt", &cfg.Prompt)
	readBool(keyConnection, "provider_logout", &cfg.ProviderLogout)
	read(keyConnection, "ca_pem", &cfg.CAPEM)
	readBool(keyConnection, "allow_hs256", &cfg.AllowHS256)
	var refreshLifetime, refreshMaxLifetime string
	read(keyConnection, "refresh_token_lifetime", &refreshLifetime)
	read(keyConnection, "refresh_token_max_lifetime", &refreshMaxLifetime)

	read(keyClaims, "username", &cfg.UsernameClaim)
	read(keyClaims, "email", &cfg.EmailClaim)
	read(keyClaims, "display_name", &cfg.DisplayNameClaim)
	read(keyClaims, "groups", &cfg.GroupsClaim)
	read(keyClaims, "picture", &cfg.PictureClaim)
	read(keyClaims, "subject", &cfg.SubjectMode)

	readList(keyAccess, "allowed_groups", &cfg.AllowedGroups)
	readList(keyAccess, "admin_groups", &cfg.AdminGroups)
	if err != nil {
		return Config{}, err
	}

	// The issuer is trimmed but otherwise kept exact: it must match the
	// provider's issuer byte for byte, trailing slash included.
	cfg.Issuer = strings.TrimSpace(cfg.Issuer)
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.ClientSecret = strings.TrimSpace(cfg.ClientSecret)
	cfg.TokenAuthMethod = strings.TrimSpace(cfg.TokenAuthMethod)
	if cfg.TokenAuthMethod == "" {
		cfg.TokenAuthMethod = oidc.AuthMethodBasic
	}
	cfg.PushedAuthorization = orDefault(cfg.PushedAuthorization, PARWhenSupported)
	if strings.TrimSpace(scopes) == "" {
		scopes = defaultScopes
	}
	cfg.Scopes = strings.Fields(scopes)
	cfg.Prompt = strings.TrimSpace(cfg.Prompt)
	cfg.UsernameClaim = orDefault(cfg.UsernameClaim, defaultUsernameClaim)
	cfg.EmailClaim = orDefault(cfg.EmailClaim, defaultEmailClaim)
	cfg.DisplayNameClaim = orDefault(cfg.DisplayNameClaim, defaultDisplayNameClaim)
	cfg.GroupsClaim = orDefault(cfg.GroupsClaim, defaultGroupsClaim)
	cfg.PictureClaim = orDefault(cfg.PictureClaim, defaultPictureClaim)
	cfg.SubjectMode = orDefault(cfg.SubjectMode, SubjectAuto)
	cfg.RefreshTokenLifetime, _ = parseLifetime(refreshLifetime)
	cfg.RefreshTokenMaxLifetime, _ = parseLifetime(refreshMaxLifetime)
	cfg.lifetimeInputs = map[string]string{
		labelRefreshLifetime:    refreshLifetime,
		labelRefreshMaxLifetime: refreshMaxLifetime,
	}
	return cfg, nil
}

// Admin form labels of the lifetime settings, as problems name them.
const (
	labelRefreshLifetime    = "Refresh token lifetime"
	labelRefreshMaxLifetime = "Refresh token absolute lifetime"
)

// LifetimePattern is the grammar of the lifetime settings: blank or 0
// (unknown), whole days up to 9999d, or hours and minutes such as 12h, 90m
// or 1h30m, up to 999999h and 9999999m. manifest.json uses the same pattern
// in the admin form and the JSON schema, so the host rejects on save what
// parseLifetime cannot read. The digit limits keep every accepted value
// clear of a time.Duration overflow.
const LifetimePattern = `^\s*(0|([0-9]{1,4})d|(?:([0-9]{1,6})h)?(?:([0-9]{1,7})m)?)\s*$`

var lifetimeRE = regexp.MustCompile(LifetimePattern)

// parseLifetime reads a value matching LifetimePattern. Blank or zero means
// unknown. It reports false for anything else.
func parseLifetime(raw string) (time.Duration, bool) {
	match := lifetimeRE.FindStringSubmatch(raw)
	if match == nil {
		return 0, false
	}
	count := func(digits string, unit time.Duration) time.Duration {
		n, _ := strconv.Atoi(digits) // digits only, at most 7
		return time.Duration(n) * unit
	}
	return count(match[2], 24*time.Hour) + count(match[3], time.Hour) + count(match[4], time.Minute), true
}

// LifetimeProblems lists lifetime settings that do not parse. They count as
// unknown, so they never stop sign-in; Configure logs them and the
// connection test fails its settings step on them.
func (c Config) LifetimeProblems() []string {
	var problems []string
	for _, label := range []string{labelRefreshLifetime, labelRefreshMaxLifetime} {
		raw := c.lifetimeInputs[label]
		if _, ok := parseLifetime(raw); !ok {
			problems = append(problems, fmt.Sprintf(
				"%s %q is not a lifetime such as 90m, 12h, 1h30m or 30d (at most 9999d, 999999h or 9999999m); it is treated as unknown.",
				label, strings.TrimSpace(raw)))
		}
	}
	return problems
}

// Problems lists settings that stop sign-in from working, in operator
// language. An empty list means the config is usable.
func (c Config) Problems() []string {
	var problems []string
	if c.Issuer == "" {
		problems = append(problems, "Issuer URL is not set.")
	} else if !strings.HasPrefix(c.Issuer, "https://") {
		problems = append(problems, "Issuer URL must start with https://.")
	}
	if c.ClientID == "" {
		problems = append(problems, "Client ID is not set.")
	}
	switch c.TokenAuthMethod {
	case oidc.AuthMethodBasic, oidc.AuthMethodPost:
	default:
		problems = append(problems, fmt.Sprintf("Token endpoint authentication %q is not supported.", c.TokenAuthMethod))
	}
	if c.PushedAuthorization != "" && !slices.Contains(PARModes, c.PushedAuthorization) {
		problems = append(problems, fmt.Sprintf("%s %q is not supported.", labelPAR, c.PushedAuthorization))
	}
	if c.Prompt != "" {
		if err := validatePrompt(c.Prompt); err != nil {
			problems = append(problems, err.Error())
		}
	}
	switch c.SubjectMode {
	case SubjectAuto, SubjectStandard, SubjectEntra:
	default:
		problems = append(problems, fmt.Sprintf("Account key %q is not supported.", c.SubjectMode))
	}
	if c.AllowHS256 && c.ClientSecret == "" {
		problems = append(problems, "HS256 ID tokens need a client secret.")
	} else if c.AllowHS256 && len(c.ClientSecret) < oidc.MinHS256SecretBytes {
		problems = append(problems, fmt.Sprintf("HS256 ID tokens need a client secret of at least %d bytes.", oidc.MinHS256SecretBytes))
	}
	if strings.TrimSpace(c.CAPEM) != "" {
		if _, err := oidc.NewHTTPClient(c.CAPEM); err != nil {
			problems = append(problems, "Custom CA does not contain a PEM certificate.")
		}
	}
	return problems
}

// googleOffline reports whether offline access uses Google's method:
// Request offline access is on and the issuer is exactly Google's. The
// sign-in then sends access_type=offline without the offline_access scope,
// keeps the refresh token Google returns without a scope check, and preserves
// an existing grant on a repeat sign-in without explicit consent. Every other
// issuer keeps the scope method: a refresh token there without
// offline_access granted may be bound to the browser session.
//
// It decides what a sign-in asks for and keeps. The rules for a token already
// stored go by isGoogle: with the setting turned off, CheckAccount still
// redeems it until the person's next sign-in.
func (c Config) googleOffline() bool {
	return c.RequestOfflineAccess && c.isGoogle()
}

// isGoogle reports whether the issuer is exactly Google's.
func (c Config) isGoogle() bool {
	return c.Issuer == c.google()
}

// ownsGrant checks the issuer and client of a stored, previously verified
// ID token before sending a refresh token or a logout hint.
func (c Config) ownsGrant(claims map[string]any, storedClientID string) bool {
	iss, _ := claims["iss"].(string)
	return storedClientID == c.ClientID && oidc.MatchIssuer(c.Issuer, iss, c.isGoogle()) && oidc.IssuedTo(claims, c.ClientID)
}

// grantOwnerChanged can establish a mismatch even with incomplete settings.
// A missing identifier alone is insufficient evidence of a change.
func (c Config) grantOwnerChanged(claims map[string]any, storedClientID string) bool {
	iss, _ := claims["iss"].(string)
	return (c.Issuer != "" && iss != "" && !oidc.MatchIssuer(c.Issuer, iss, c.isGoogle())) ||
		(c.ClientID != "" && storedClientID != "" && c.ClientID != storedClientID)
}

// grantMismatch says, for the log, why a stored grant is not used and what
// brings the re-check back. It names settings, never a value from the token.
func (c Config) grantMismatch(claims map[string]any, storedClientID string) string {
	iss, _ := claims["iss"].(string)
	sub, _ := claims["sub"].(string)
	again := "the person signs in again"
	if c.isGoogle() && !slices.Contains(strings.Fields(c.Prompt), "consent") {
		// An ordinary Google sign-in may bring no refresh token and then
		// leaves the stored state in place.
		again = "the person signs in again with consent (set Prompt to Always ask for consent (consent) until then)"
	}
	if !c.RequestOfflineAccess {
		// A sign-in now stores a state without a refresh token.
		again = "Request offline access is turned on and " + again
	}
	switch {
	case iss == "" || sub == "":
		return "the stored ID token is missing or unreadable, so the issuer and client of the stored refresh token are unknown;" +
			" the account is checked again after " + again
	case c.Issuer != "" && !oidc.MatchIssuer(c.Issuer, iss, c.isGoogle()):
		return "the stored refresh token comes from another issuer than the configured Issuer URL;" +
			" the account is checked again after the setting is restored. A sign-in with a different account key leaves this account unchecked"
	case storedClientID == "":
		return "the stored grant does not identify a unique Client ID, so the account is checked again after " + again
	default:
		return "the stored refresh token was issued to another client than the configured Client ID;" +
			" the account is checked again after the setting is restored or " + again
	}
}

// issuedByGoogle reports whether ID token claims name Google as the issuer,
// in either form Google documents, whatever issuer is configured now.
func (c Config) issuedByGoogle(claims map[string]any) bool {
	iss, _ := claims["iss"].(string)
	return oidc.MatchIssuer(c.google(), iss, true)
}

func (c Config) google() string {
	if c.googleIssuer != "" {
		return c.googleIssuer
	}
	return oidc.GoogleIssuer
}

// hasGroupRules reports whether allowed or admin groups are set.
func (c Config) hasGroupRules() bool {
	return len(c.AllowedGroups) > 0 || len(c.AdminGroups) > 0
}

// RequestedScopes returns the scopes to request: openid first, then the
// configured scopes and the optional groups and offline_access toggles. With
// Google's method offline_access is never sent, not even from Scopes: Google
// does not list it, and public reports have Google refusing the sign-in with
// invalid_scope.
func (c Config) RequestedScopes() []string {
	scopes := []string{"openid"}
	google := c.googleOffline()
	add := func(scope string) {
		if google && scope == "offline_access" {
			return
		}
		if scope != "" && !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	for _, scope := range c.Scopes {
		add(scope)
	}
	if c.RequestGroupsScope {
		add("groups")
	}
	if c.RequestOfflineAccess {
		add("offline_access")
	}
	return scopes
}

// googleScopeProblems checks the scopes that would reach Google. Keep this
// check on authorization requests so it cannot interrupt an existing grant.
func (c Config) googleScopeProblems(scopes []string) []string {
	var problems []string
	if !slices.ContainsFunc(scopes, func(scope string) bool {
		name := googleIdentityScope(scope)
		return name == "email" || name == "profile"
	}) {
		problems = append(problems, "Google requires email, profile or both in addition to openid. Add email or profile to Scopes.")
	}
	if slices.Contains(scopes, "groups") {
		var remedies []string
		if c.RequestGroupsScope {
			remedies = append(remedies, "turn Request the groups scope off")
		}
		if slices.Contains(c.Scopes, "groups") {
			remedies = append(remedies, "remove groups from Scopes")
		}
		problems = append(problems, "Google has no groups scope and is reported to refuse a sign-in that asks for it: "+
			strings.Join(remedies, " and ")+".")
	}
	if slices.Contains(scopes, "offline_access") {
		problems = append(problems, "Google has no offline_access scope and is reported to refuse a sign-in that asks for it:"+
			" remove offline_access from Scopes; Request offline access sends access_type=offline instead.")
	}
	return problems
}

// googleIdentityScope returns the discovery name for an identity scope,
// including Google's URL aliases, or an empty string for any other scope.
func googleIdentityScope(scope string) string {
	switch scope {
	case "openid", "email", "profile":
		return scope
	case "https://www.googleapis.com/auth/userinfo.email":
		return "email"
	case "https://www.googleapis.com/auth/userinfo.profile":
		return "profile"
	default:
		return ""
	}
}

func (c Config) clientSettings() oidc.Settings {
	return oidc.Settings{
		Issuer:          c.Issuer,
		ClientID:        c.ClientID,
		ClientSecret:    c.ClientSecret,
		TokenAuthMethod: c.TokenAuthMethod,
		AllowHS256:      c.AllowHS256,
		CAPEM:           c.CAPEM,
		Google:          c.isGoogle(),
	}
}

func validatePrompt(prompt string) error {
	values := strings.Fields(prompt)
	for _, value := range values {
		if !slices.Contains(promptValues, value) {
			return fmt.Errorf("prompt value %q is not one of %s", value, strings.Join(promptValues, ", "))
		}
	}
	if slices.Contains(values, "none") && len(values) > 1 {
		return fmt.Errorf("prompt none cannot be combined with other values")
	}
	return nil
}

func orDefault(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func stringField(values map[string]any, key, field string) (string, error) {
	raw, ok := values[field]
	if !ok || raw == nil {
		return "", nil
	}
	value, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("config %s.%s must be a string", key, field)
	}
	return value, nil
}

func boolField(values map[string]any, key, field string) (bool, error) {
	raw, ok := values[field]
	if !ok || raw == nil {
		return false, nil
	}
	switch value := raw.(type) {
	case bool:
		return value, nil
	case string:
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "true":
			return true, nil
		case "false", "":
			return false, nil
		}
	}
	return false, fmt.Errorf("config %s.%s must be a boolean", key, field)
}

// listField accepts a list of strings or one string with one entry per line,
// as the admin form's text area sends. Commas do not separate entries: group
// names such as LDAP DNs contain them.
func listField(values map[string]any, key, field string) ([]string, error) {
	raw, ok := values[field]
	if !ok || raw == nil {
		return nil, nil
	}
	var items []string
	switch value := raw.(type) {
	case string:
		items = strings.FieldsFunc(value, func(r rune) bool { return r == '\n' || r == '\r' })
	case []any:
		for _, entry := range value {
			s, ok := entry.(string)
			if !ok {
				return nil, fmt.Errorf("config %s.%s must list strings", key, field)
			}
			items = append(items, s)
		}
	default:
		return nil, fmt.Errorf("config %s.%s must be a list of strings", key, field)
	}
	var out []string
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" && !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	return out, nil
}
