package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
)

// protectedClaims are never taken from userinfo: they describe the signed ID
// token or key the account, so only the verified token may set them.
var protectedClaims = map[string]struct{}{
	"iss": {}, "sub": {}, "aud": {}, "azp": {}, "exp": {}, "iat": {}, "nbf": {},
	"nonce": {}, "auth_time": {}, "at_hash": {}, "c_hash": {}, "acr": {}, "amr": {},
	"sid": {}, "jti": {}, "tid": {}, "oid": {},
}

// microsoftIssuerHosts identify Entra ID issuers for the automatic account key.
var microsoftIssuerHosts = []string{
	"login.microsoftonline.com",
	"login.microsoftonline.us",
	"login.partner.microsoftonline.cn",
	"login.chinacloudapi.cn",
	"sts.windows.net",
}

// errNotPermitted is returned when the account fails the allowed-groups rule.
var errNotPermitted = errors.New("not in an allowed group")

// A malformed domain cannot authorize a sign-in or establish that someone
// left an organization during a re-check.
var errInvalidGoogleDomain = errors.New("the Google ID token has an unusable hd claim")

// mergeClaims overlays userinfo on the ID token claims, except the protected
// claims, which keep the verified token's values.
func mergeClaims(idToken, userinfo map[string]any) map[string]any {
	merged := make(map[string]any, len(idToken)+len(userinfo))
	for key, value := range idToken {
		merged[key] = value
	}
	for key, value := range userinfo {
		if _, protected := protectedClaims[key]; protected {
			continue
		}
		merged[key] = value
	}
	return merged
}

// lookupClaim resolves a claim path. The whole path is tried as a claim name
// first, so names containing dots or colons (Zitadel's
// "urn:zitadel:iam:org:project:roles", URL-style names) work; otherwise dots
// walk into nested objects, as in "realm_access.roles".
func lookupClaim(claims map[string]any, path string) (any, bool) {
	if value, ok := claims[path]; ok {
		return value, true
	}
	if !strings.Contains(path, ".") {
		return nil, false
	}
	var current any = claims
	for _, part := range strings.Split(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = object[part]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func stringClaim(claims map[string]any, path string) string {
	value, ok := lookupClaim(claims, path)
	if !ok {
		return ""
	}
	s, _ := value.(string)
	return strings.TrimSpace(s)
}

// extractGroups reads group names from the claim at path. It accepts a list of
// strings (plain names, Keycloak paths, Kanidm SPNs and UUIDs, Entra GUIDs), a
// single string, an object whose keys are the groups (Zitadel project roles),
// and a list of objects with a name field.
func extractGroups(claims map[string]any, path string) []string {
	value, ok := lookupClaim(claims, path)
	if !ok {
		return nil
	}
	var groups []string
	add := func(group string) {
		group = strings.TrimSpace(group)
		if group != "" && !slices.Contains(groups, group) {
			groups = append(groups, group)
		}
	}
	switch v := value.(type) {
	case string:
		add(v)
	case []any:
		for _, entry := range v {
			switch e := entry.(type) {
			case string:
				add(e)
			case map[string]any:
				for _, field := range []string{"name", "displayName", "display", "value"} {
					if s, ok := e[field].(string); ok && s != "" {
						add(s)
						break
					}
				}
			}
		}
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			add(key)
		}
	}
	return groups
}

// groupMembership reads the complete group membership from the claim at path
// for the host's access decisions. Unlike extractGroups it never guesses: it
// returns nil (membership unknown) when the claim is absent, which is also how
// an Entra group overage arrives, or when any part of it is malformed, because
// a partial list could match the wrong rule. A present claim with no entries
// is a verified empty membership. Ids are the values exactly as the provider
// sent them; source fingerprints the issuer, client and claim path.
func groupMembership(claims map[string]any, path, issuer, clientID string) *pluginv1.AuthGroupMembership {
	value, ok := lookupClaim(claims, path)
	if !ok {
		return nil
	}
	membership := &pluginv1.AuthGroupMembership{Source: groupSource(issuer, clientID, path)}
	seen := map[string]struct{}{}
	addNamed := func(id, name string) bool {
		if strings.TrimSpace(id) == "" {
			return false
		}
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			membership.Groups = append(membership.Groups, &pluginv1.AuthGroup{Id: id, Name: name})
		}
		return true
	}
	add := func(id string) bool { return addNamed(id, groupDisplayName(id)) }
	switch v := value.(type) {
	case string:
		if !add(v) {
			return nil
		}
	case []any:
		for _, entry := range v {
			ok := false
			switch e := entry.(type) {
			case string:
				ok = add(e)
			case map[string]any:
				// A label can repeat across groups, so an object needs its
				// stable id ("id", or SCIM's "value"); the label is the name.
				ok = addNamed(firstString(e, "id", "value"), firstString(e, "name", "displayName", "display"))
			}
			if !ok {
				return nil
			}
		}
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if !add(key) {
				return nil
			}
		}
	default:
		return nil
	}
	return membership
}

// groupSource fingerprints where membership is read: the issuer, the client
// and the groups claim path. The client is part of it because some claims
// are scoped to the client's project (Zitadel's project roles), so the same
// role key can mean something else under another client.
func groupSource(issuer, clientID, path string) string {
	sum := sha256.Sum256([]byte("oidc\x00" + issuer + "\x00" + clientID + "\x00" + path))
	return "oidc:" + hex.EncodeToString(sum[:16])
}

// firstString is the first of fields that holds a non-empty string.
func firstString(object map[string]any, fields ...string) string {
	for _, field := range fields {
		if s, ok := object[field].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// groupDisplayName is the operator-facing form of a group id: the last
// segment of a Keycloak path, or the name part of a Kanidm SPN.
func groupDisplayName(id string) string {
	name := id
	if i := strings.LastIndex(name, "/"); i >= 0 && i < len(name)-1 {
		name = name[i+1:]
	}
	if before, _, found := strings.Cut(name, "@"); found && before != "" {
		name = before
	}
	return name
}

// groupMatches compares a configured group with one the provider sent,
// ignoring ASCII case. A Keycloak path matches with or without its leading slash
// ("/silo-users" and "silo-users"), and a configured name without "@" matches
// a Kanidm SPN by its name part ("silo-users" matches "silo-users@idm.example").
func groupMatches(configured, actual string) bool {
	if asciiEqualFold(configured, actual) {
		return true
	}
	configuredPath := strings.TrimPrefix(configured, "/")
	actualPath := strings.TrimPrefix(actual, "/")
	if asciiEqualFold(configuredPath, actualPath) {
		return true
	}
	if !strings.Contains(configured, "@") {
		if name, _, found := strings.Cut(actual, "@"); found && asciiEqualFold(configuredPath, name) {
			return true
		}
	}
	return false
}

// asciiEqualFold compares strings ignoring ASCII case only. strings.EqualFold
// applies Unicode folding, which makes look-alikes such as "ſilo-admins"
// (U+017F) or a Kelvin sign (U+212A) match "silo-admins" and "k". Group names
// decide AllowedGroups and AdminGroups, so only exact or ASCII-case matches
// count. This matches silo-plugin-auth-ldap.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

func memberOfAny(configured, actual []string, matches func(string, string) bool) bool {
	for _, want := range configured {
		for _, have := range actual {
			if matches(want, have) {
				return true
			}
		}
	}
	return false
}

// emailVerified passes email_verified through: nil when absent, and the
// provider's value when it is a boolean or the strings "true"/"false". In
// OpenID Connect it describes only the standard email claim, so it is nil when
// the email comes from another claim.
func emailVerified(claims map[string]any, emailClaim string) *bool {
	if emailClaim != defaultEmailClaim {
		return nil
	}
	switch v := claims["email_verified"].(type) {
	case bool:
		return &v
	case string:
		switch normalized := strings.ToLower(strings.TrimSpace(v)); normalized {
		case "true", "false":
			verified := normalized == "true"
			return &verified
		}
	}
	return nil
}

// pictureURL keeps only absolute http(s) URLs. The plugin never fetches it.
func pictureURL(claims map[string]any, path string) string {
	raw := stringClaim(claims, path)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return ""
	}
	return raw
}

func displayName(claims map[string]any, path string) string {
	if name := stringClaim(claims, path); name != "" {
		return name
	}
	given := stringClaim(claims, "given_name")
	family := stringClaim(claims, "family_name")
	return strings.TrimSpace(given + " " + family)
}

// externalSubject builds the stable account key: the exact issuer, "|", and
// sub; or, for Entra ID, tid "|" oid, because Entra's sub is pairwise per
// application.
func externalSubject(cfg Config, claims map[string]any) (string, error) {
	iss, _ := claims["iss"].(string)
	sub, _ := claims["sub"].(string)
	if iss == "" || sub == "" {
		return "", fmt.Errorf("token has no iss or sub")
	}
	mode := cfg.SubjectMode
	if mode == SubjectAuto {
		mode = SubjectStandard
		if isMicrosoftIssuer(iss) {
			mode = SubjectEntra
		}
	}
	if mode == SubjectEntra {
		tid, _ := claims["tid"].(string)
		oid, _ := claims["oid"].(string)
		if tid == "" || oid == "" {
			return "", fmt.Errorf("the account key is Entra tenant and object ID, but the ID token has no tid or oid claim (request the profile scope)")
		}
		return tid + "|" + oid, nil
	}
	return iss + "|" + sub, nil
}

func isMicrosoftIssuer(issuer string) bool {
	parsed, err := url.Parse(issuer)
	if err != nil {
		return false
	}
	return slices.Contains(microsoftIssuerHosts, strings.ToLower(parsed.Hostname()))
}

// googleDomain reads a single hosted domain from the current ID token.
// Google defines a missing hd as no hosted domain. Without a fresh ID token
// membership is unknown, as it is for a malformed claim.
// https://developers.google.com/identity/openid-connect/openid-connect#an-id-tokens-payload
func (c Config) googleDomain(claims map[string]any, freshIDToken bool) ([]string, *pluginv1.AuthGroupMembership) {
	if !freshIDToken {
		return nil, nil
	}
	raw, present := claims["hd"]
	if !present {
		return nil, &pluginv1.AuthGroupMembership{Source: groupSource(c.Issuer, c.ClientID, "hd")}
	}
	domain, ok := raw.(string)
	if !ok || domain == "" || domain != strings.TrimSpace(domain) || strings.ContainsAny(domain, "/@*") {
		return nil, nil
	}
	return []string{domain}, groupMembership(claims, "hd", c.Issuer, c.ClientID)
}

// buildAccount maps verified claims to the typed response and applies the
// group rules. It returns errNotPermitted when the allowed-groups rule fails.
func buildAccount(cfg Config, claims map[string]any, freshIDToken bool) (*pluginv1.AuthenticateResponse, error) {
	subject, err := externalSubject(cfg, claims)
	if err != nil {
		return nil, err
	}
	var groups []string
	var membership *pluginv1.AuthGroupMembership
	matches := groupMatches
	if cfg.isGoogle() && cfg.GroupsClaim == "hd" {
		groups, membership = cfg.googleDomain(claims, freshIDToken)
		if membership == nil && cfg.hasGroupRules() {
			return nil, errInvalidGoogleDomain
		}
		matches = asciiEqualFold
	} else {
		groups = extractGroups(claims, cfg.GroupsClaim)
		membership = groupMembership(claims, cfg.GroupsClaim, cfg.Issuer, cfg.ClientID)
	}
	if len(cfg.AllowedGroups) > 0 && !memberOfAny(cfg.AllowedGroups, groups, matches) {
		return nil, errNotPermitted
	}
	role := pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_UNSPECIFIED
	if len(cfg.AdminGroups) > 0 {
		role = pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_USER
		if memberOfAny(cfg.AdminGroups, groups, matches) {
			role = pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_ADMIN
		}
	}
	iss, _ := claims["iss"].(string)
	return &pluginv1.AuthenticateResponse{
		ExternalSubject: subject,
		Issuer:          iss,
		Username:        stringClaim(claims, cfg.UsernameClaim),
		Email:           stringClaim(claims, cfg.EmailClaim),
		EmailVerified:   emailVerified(claims, cfg.EmailClaim),
		DisplayName:     displayName(claims, cfg.DisplayNameClaim),
		Groups:          groups,
		PictureUrl:      pictureURL(claims, cfg.PictureClaim),
		ManagedRole:     role,
		GroupMembership: membership,
	}, nil
}
