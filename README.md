# OpenID Connect Sign-in Plugin for Silo

First-party [Silo](https://github.com/Silo-Server/silo-server) plugin that lets
people sign in with an OpenID Connect provider, such as Authelia, authentik,
Pocket ID, Keycloak, Kanidm, Zitadel, Tinyauth, or Google.

The plugin talks to the provider and returns facts about the person: a stable
account key, username, email, whether the provider verified the email, display
name, groups, picture URL, and the Silo role its group rules assign. Silo
decides what to do with them: it links or creates the account, applies the
role, and manages sessions. The plugin holds no Silo account logic.

## What it does

- Discovers the provider from its issuer and requires the discovery document's
  `issuer` to match the setting exactly. A trailing slash is significant
  (authentik's issuer has one).
- Sends PKCE S256 and a nonce on every sign-in, whatever the provider
  advertises.
- Uses pushed authorization requests (PAR, RFC 9126) when the provider's
  discovery document has a `pushed_authorization_request_endpoint`, unless
  **Pushed authorization requests** is set to Never. The plugin posts the
  sign-in request to that endpoint, authenticated as Silo the same way as at
  the token endpoint, and sends the browser to the provider with only
  `client_id` and the returned `request_uri`, so the browser can neither read
  nor change the request. A failed push fails the sign-in start: the plugin
  never retries it in the browser URL, and the push never follows a redirect.
  The provider's `request_uri` lives briefly (60 seconds in Keycloak), so
  reloading the provider's login page after it expires shows the provider's
  error page, and the person starts again from Silo. Some providers also
  consume the `request_uri` on the first request (Pocket ID v2.19.3 does), so
  there reloading the provider's login page fails even before it expires.
  Discovery is cached for an hour, so a provider that starts or stops
  offering PAR is picked up within the hour, or at once when the settings are
  saved.
- Validates the ID token: signature, `iss`, `aud` and `azp`, `exp`, `iat`,
  `nbf`, and `nonce`. `aud` must include the client ID and may name others,
  such as a Zitadel project ID; `azp`, when present, must be the client ID.
  It accepts RS256/384/512, PS256/384/512,
  ES256/384/512, EdDSA, and the post-quantum ML-DSA-44/65/87 (FIPS 204, with
  the JOSE identifiers of RFC 9964). HS256 (signed with the client secret) is
  refused unless the operator turns on **Allow HS256 ID tokens** under
  **Advanced**. The token's `alg` is checked against that list before any key
  is used, and a JWKS key that names an `alg` verifies only that algorithm.
  ML-DSA tokens are several kilobytes (ML-DSA-87 signatures alone are about
  6 KB encoded); with **Sign out at the provider**, the ID token travels in
  the sign-out URL, so a proxy in front of the provider must accept long URLs.
- Caches discovery for one hour. Signing keys expire with discovery or
  sooner if the provider sets a shorter `Cache-Control: max-age`, accounting
  for the response's `Age`. With `no-store` or `no-cache`, as Keycloak and
  Authelia send, the plugin loads fresh keys for each sign-in or re-check.
  It can use the same keys for the ID token and signed UserInfo within that
  operation. An unknown key ID can trigger an extra fetch
  of a cached set at most once every 10 seconds. JWKS entries
  the plugin cannot parse, such as an Ed448 key or an RSA key above 8192 bits,
  are skipped rather than failing the whole set. The connection test lists
  skipped signing keys once the provider advertises an algorithm the plugin
  accepts (it leaves out encryption keys). A token is refused with the skipped
  key named when its `kid` points to that key, or when it has no `kid` and no
  key the plugin parsed can verify it.
- Requires a Bearer access token on code exchange and refresh when the
  provider has a UserInfo endpoint. Nothing else uses that token, so a provider
  without the endpoint may leave it out.
- Always calls userinfo when the provider has an endpoint and merges it over
  the ID token claims, because Authelia 4.39 and Zitadel put profile, email,
  and group claims only there. A signed UserInfo response must name the
  exact issuer and include the client ID in its audience. Every response
  must include the ID token's subject. Userinfo never overrides `iss`, `sub`, `tid`,
  `oid`, or the other token claims.
- Keys accounts by the exact issuer, `|`, and `sub`. For Microsoft Entra ID it
  uses tenant ID `|` object ID, because Entra's `sub` differs per application.
- Reports `email_verified` only for the standard `email` address that the
  provider verified. If UserInfo changes the address without supplying its
  verification status, the status is unset. A UserInfo response without an
  address cannot verify the ID token's address, only say that it is
  unverified.
- Applies two group rules at every sign-in and re-check: **allowed groups**
  (people in none are refused) and **admin groups** (members get the Silo
  admin role, everyone else the user role).
- Reports the person's complete group membership so Silo can map provider
  groups to access groups. Group ids are the claim values exactly as the
  provider sent them, such as a Keycloak path with its leading `/`; a group
  sent as an object needs its `id` (or SCIM `value`), and its label becomes
  the name. When the groups claim is missing, malformed, or replaced by an
  Entra overage reference, it reports the membership as unknown rather than
  empty. Changing the issuer, client ID, or groups claim tells Silo the
  group ids may mean something else, and Silo asks an administrator to check
  its rules. When
  Silo needs an account's groups and a re-check brings no groups claim, it
  answers that it cannot check instead of confirming the account.
- Answers Silo's account re-checks by redeeming the stored refresh token,
  then re-applies the group rules. A refreshed ID token must still name this
  client and the same subject. It may omit `nonce`. If present, the value
  must be the original sign-in nonce, even after multiple refreshes.
  The plugin keeps a refresh token only when
  **Request offline access** is on and the provider granted `offline_access`
  (Google: see the next point).
  Without one, once a refresh token is past its lifetime, or when the
  refreshed ID token names somebody or something else, it reports that it
  cannot check, and Silo gives the sessions an absolute age limit instead.
  The same limit applies when a refresh lacks usable credentials, UserInfo
  lacks a usable subject, or signed UserInfo fails the issuer or audience
  check. The plugin keeps any rotated refresh token for the next check.
  Network outages and temporary signing key failures still follow Silo's
  outage policy.
- Uses Google's own method for offline access when the issuer is exactly
  `https://accounts.google.com`. Google does not list the `offline_access`
  scope and documents `access_type=offline` for refresh tokens, so the
  plugin sends that instead of the scope and keeps the refresh token Google
  returns. Google documents a refresh token only at the first code exchange,
  so an ordinary repeat sign-in without one leaves the stored refresh token
  in place (while a sign-in that asked for consent replaces it). With offline
  access on, the plugin requests `consent` on linking sign-ins and whenever
  **Prompt** is set to `consent`. Google may end a refresh token that goes
  unused for six months and documents no rotation, so there **Refresh token
  lifetime** counts from the last successful refresh. A refresh whose answer
  the plugin lost leaves revocations detectable, on the premise that Google
  does not rotate; if it did, a refusal after a lost answer would sign the
  person out. See [Google](#google).
- Accepts Google ID tokens whose `iss` is `accounts.google.com`, a form
  Google documents for its own tokens ("Always `https://accounts.google.com`
  or `accounts.google.com`"), and keys the account by
  `https://accounts.google.com` either way. Every other issuer must match
  exactly.
- Records the original client ID with the grant and checks it alongside the
  stored ID token's issuer, audience and authorized party before redeeming
  a refresh token or sending `id_token_hint` on sign-out. For older grants,
  the plugin can recover the client ID from `azp` or a single distinct
  audience. If several audiences are listed without `azp`, it withholds both
  tokens and Silo applies its session age limit until a new sign-in grants a
  refresh token. With Google, this may require asking for consent again.
  After the issuer URL or client ID changes, the stored token is
  left unused and the plugin answers, without contacting the provider, that
  it cannot check the account. That also happens when the value is mistyped
  or the issuer is written in another form, and Silo keeps the answer for its
  re-check interval (12 hours by default) after the setting is corrected,
  applying its absolute session age meanwhile. Restoring the original
  setting lets Silo re-check the account again if the token is still valid.
  If the change stays, re-checks resume only after a sign-in that gets the
  same account key and a new refresh token (with Google, a sign-in that asks
  for consent; see [Google](#google)). A sign-in at another issuer gets
  another account key, except with Entra's `tid` and `oid` in the same
  tenant, and so does a sign-in under a new client ID at a provider that
  gives each client its own `sub`. The identity under the old key then stays
  unchecked, and its sessions end at Silo's age limit.
- Treats a refused refresh token as a revocation only while the token is
  known to be inside its lifetime, from the provider's `refresh_expires_in`
  (with Google's issuer, Google's `refresh_token_expires_in`), the
  `exp` of a JWT refresh token, or the **Refresh token lifetime**
  setting. Providers refuse expired and revoked tokens with the same
  `invalid_grant` error, so without a lifetime a refusal only reports that
  the account cannot be checked. A refusal at or after the **Refresh token
  absolute lifetime**, or after a refresh whose answer was lost (except with
  Google, as above), also counts as expiry. A refused or expired token is
  dropped from Silo, so it is never presented again; a token Google refuses
  because of an account restriction is kept (see [Google](#google)).
- Loads the provider's discovery document and signing keys before it decides
  whether enough time is left to redeem a refresh token, so a slow provider
  cannot make it spend a rotated token it has no time to hand back.
- Builds the provider logout URL for web sign-out when the operator turns it
  on and the provider has an `end_session_endpoint`.
- Serves the login-button icon from its own public `/assets/` route.

The plugin refuses redirects at the token, UserInfo and PAR endpoints. The
provider must publish their final HTTPS URLs in discovery.
There is no option to skip TLS verification. For a provider with a private
certificate authority, paste the CA certificate into **Custom CA certificate**.

## Setup

1. Install the plugin in Silo and open its settings.
2. At the provider, create a confidential client for Silo. Register the
   redirect URI shown on Silo's Sign-in settings page, which has the form
   `https://<silo>/api/v2/auth/oauth/<installation id>/callback`.
3. Under **Provider connection**, enter the issuer URL, client ID, and client
   secret. Run the connection test.
4. If the provider sends groups, set **Allowed groups** and **Admin groups**
   under **Access rules**.
5. To let Silo re-check accounts at the provider, turn on **Request offline
   access**. Silo keeps the refresh token only when the provider grants
   `offline_access` (with Google's issuer: whenever Google returns one for
   `access_type=offline`). Some providers (Keycloak, Kanidm) also issue refresh
   tokens without it, but those end with the browser session, and the
   provider's refusal would sign the person out of Silo. Turning offline
   access off stops storing new refresh tokens, though Silo still re-checks
   an account with its stored token until the person's next sign-in; without
   a usable refresh token, sessions get an absolute age limit.
6. Make the provider's refresh-token lifetime longer than Silo's re-check
   interval (12 hours by default) plus about an hour. Silo re-checks an
   account when its session refreshes, and an hourly task re-checks accounts
   that still have live sessions, API keys or Audiobookshelf sessions.
   Providers refuse expired and revoked refresh tokens with the same error.
   Unless the provider reports the lifetime, enter it as **Refresh token
   lifetime**; within it, a refusal signs the person out of Silo. Authelia
   never reports it. Keycloak reports it for offline tokens only when
   **Offline Session Max Limited** is on; otherwise enter the realm's
   **Offline Session Idle** (30 days by default). The setting is the
   per-token lifetime, counted from when the token was issued or last
   renewed; if several limits apply, enter the shortest. A value longer than
   the real one signs people out when their tokens merely expire. Left blank
   or set to `0`, a refusal counts as a revocation only if the provider
   reports the token's lifetime; otherwise the plugin answers that it cannot
   check the account and, unless an absolute lifetime or a lost earlier
   answer explains the refusal (Google has more cases; see
   [Google](#google)), logs a warning naming this setting. Silo then
   ends each of the person's sessions at its age limit, counted from the
   sign-in that opened it, so a session already older than that ends at its
   next refresh. If the provider also caps refresh tokens at a fixed age from
   sign-in (Zitadel's **Refresh Token Expiration**), enter that cap as
   **Refresh token absolute lifetime**, or active people are signed out when
   it ends.
7. If you turn on **Sign out at the provider**, register Silo's sign-in page
   as a post-logout redirect URI at the provider. Keycloak and Zitadel refuse
   the sign-out otherwise.

### Settings

| Group | Key | Default | Notes |
|---|---|---|---|
| Button label | `display_name.value` | Single sign-on | The provider's name, such as `authentik`. Silo shows it on the login button and in sentences such as "Connect authentik", so leave out "Sign in with". |
| Button icon | `icon_url_path.value` | `sso.png` | `sso.png` or `sso.svg`, served from the plugin's `/assets/` route. Silo uses the default until the setting is saved. The Apple apps do not draw SVG icons. |
| Provider connection | `issuer_url` | | Exact issuer, https only. |
| | `client_id`, `client_secret` | | The secret is stored encrypted by Silo. |
| | `token_endpoint_auth_method` | `client_secret_basic` | Or `client_secret_post`. |
| | `pushed_authorization` | `when_supported` | `when_supported` uses PAR when the provider offers it. `always` fails sign-in when the provider does not; use it when the provider requires PAR for Silo's client. `never` sends the request in the browser URL. Blank means `when_supported`. |
| | `scopes` | `openid profile email` | `openid` is always sent. |
| | `request_groups_scope` | off | Adds `groups`. |
| | `request_offline_access` | off | Adds `offline_access`. Re-checks need it granted. With Google's issuer it sends `access_type=offline` instead. |
| | `refresh_token_lifetime` | blank (unknown) | The provider's per-token refresh-token lifetime: whole days (`30d`, at most `9999d`), or hours and minutes (`12h`, `90m`, `1h30m`). Needed unless the provider reports it. Blank or `0` means unknown. |
| | `refresh_token_max_lifetime` | blank (none) | The provider's absolute refresh-token cap counted from sign-in, in the same format. A refusal at or after it counts as expiry. Blank or `0` means none. |
| | `prompt` | Provider default | `login`, `select_account`, or `consent`. A prompt Silo sends (`login` when linking, `select_account` to switch accounts) replaces it. With Google's issuer `login` is sent as `select_account` and, with `request_offline_access` on, a configured `consent` is kept; see [Google](#google). |
| | `provider_logout` | off | End the provider session on web sign-out. Register Silo's sign-in page as a post-logout redirect URI. |
| | `ca_pem` | | Extra trusted CA certificates. |
| | `allow_hs256` | off | Accept HS256 ID tokens. |
| Claim mapping | `username`, `email`, `display_name`, `groups`, `picture` | `preferred_username`, `email`, `name`, `groups`, `picture` | Claim paths; dots walk into nested objects. |
| | `subject` | `auto` | `auto`, `standard` (iss + sub), or `entra` (tid + oid). |
| Access rules | `allowed_groups`, `admin_groups` | empty | One group per line. Commas are part of the name. |

Changing the account key setting after people have signed in disconnects their
Silo accounts from the provider.

### Provider notes

| Provider | Issuer | Groups |
|---|---|---|
| Authelia | `https://auth.example` | Offers PAR; with `require_pushed_authorization_requests` on the client, set **Pushed authorization requests** to Always. Turn on the groups scope. Groups and email arrive only through userinfo. No logout endpoint. Refresh tokens need offline access and consent. The default refresh-token lifespan is 90 minutes, so most re-checks would find the token expired: add a custom lifespan under `identity_providers.oidc.lifespans.custom` with a longer `refresh_token`, set it as the client's `lifespan`, and enter the same value as **Refresh token lifetime**. Authelia does not report the lifetime. |
| authentik | `https://auth.example/application/o/<slug>/` (trailing slash) | Sent with the `profile` scope. `email_verified` is always false. Set a signing key on the provider (RSA, ECDSA, Ed25519, or ML-DSA; the plugin cannot verify Ed448), or allow HS256. |
| Pocket ID | `https://id.example` | Turn on the groups scope. Pocket ID offers PAR. v2.9.0 refuses the push when **Client authentication** is HTTP Basic (`client_secret_basic`), because its PAR endpoint ignores Basic credentials when the form carries `client_id`, which every push does. It answers with an error the connection test cannot tell apart from a refused test redirect URI, so the test passes as not confirmed. v2.19.3 accepts the push. To fix a refused sign-in, upgrade Pocket ID, or choose Form body (`client_secret_post`), or set **Pushed authorization requests** to Never. |
| Keycloak | `https://kc.example/realms/<realm>` | Offers PAR; when the client's **Pushed Authorization Request Required** is on, set **Pushed authorization requests** to Always. Add a group membership mapper. Full paths such as `/silo-users` match `silo-users`. Keep `offline_access` among the client's optional scopes. Offline tokens report their lifetime only when the realm's **Offline Session Max Limited** is on; otherwise enter the realm's **Offline Session Idle** (`30d` by default) as **Refresh token lifetime**. Without it, Silo cannot tell a revoked token from an expired one, so a person removed at Keycloak keeps their Silo sessions and API keys until Silo's absolute age limit. With offline access on, Keycloak 26 does not reuse its browser session for the next sign-in and asks for the password again. For provider sign-out, add Silo's sign-in page to **Valid post logout redirect URIs**. |
| Kanidm | `https://idm.example/oauth2/openid/<client>` | Turn on the groups scope and add it to the scope map. Groups arrive as `name@domain` and UUIDs; `silo-users` matches `silo-users@domain`. Leave offline access off: Kanidm refuses scopes missing from the scope map, and the refresh tokens it issues without `offline_access` are not kept, so sessions get Silo's absolute age limit. `preferred_username` is the SPN `name@domain`; Silo uses the part before the `@` (such as `bob`) as a new account's username. |
| Zitadel | `https://zitadel.example` | Does not offer PAR, so sign-in uses the browser URL. Add scope `urn:zitadel:iam:org:projects:roles` and set the groups claim to `urn:zitadel:iam:org:project:roles`; role keys are the groups. Zitadel reports no refresh-token lifetime: enter its **Refresh Token Idle Expiration** (30 days by default) as **Refresh token lifetime** and its **Refresh Token Expiration** (90 days by default) as **Refresh token absolute lifetime**. The latter counts from sign-in however often the token rotates; without it, people are signed out of Silo when it ends. For provider sign-out, add Silo's sign-in page to the application's **Post Logout URIs**. |
| Tinyauth | `https://tinyauth.example` | Turn on the groups scope; groups come from its LDAP backend. No logout endpoint. `sub` is derived from the username, so renaming a user in the directory disconnects their Silo account. |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant id>/v2.0` | Group object IDs. Single-tenant issuers only. |
| Google | `https://accounts.google.com` | No groups claim. See [Google](#google) below. |

### Google

**Who can sign in.** Without group rules, everyone the Google Cloud project
admits can sign in. With user type External that is anyone with a Google
Account; Testing status limits it to the listed test users only if Silo asks
for more than `openid`, `email` and `profile`. Silo creates an account for
each new person unless **Create accounts on first sign-in**, which is on by
default, is off for this provider. In a project of a Google Cloud
organization, user type Internal admits only that organization's members.
Personal admits only the Google Account that created the application, and
cannot be changed to another type later.

Google sends no `groups` claim, so with the default groups claim an **Allowed
groups** rule refuses everyone, and an **Admin groups** rule makes everyone a
regular user. To admit only the accounts of one Google Workspace or Cloud
organization, set **Groups claim** to `hd` and enter its domain, such as
`example.com`, under **Allowed groups**. Enter each domain on its own line;
subdomains and wildcards do not match. Google sends
[`hd`](https://developers.google.com/identity/openid-connect/openid-connect#an-id-tokens-payload)
only for accounts that belong to an organization, and names it as the claim
to check when access is limited to a domain.

Leave Silo's **Match existing accounts by email** off unless the project
admits only your own organization. Google marks an address as verified when
the Google Account is created, and for an address that is neither
`@gmail.com` nor an organization's address it
[does not vouch](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)
for who holds the mailbox today.

**Setup.** Leave **Request the groups scope** off. Test Connection fails if
Silo would request `groups` or `offline_access`, if **Allowed groups** requires
the default `groups` claim, or if **Account key** is set to Entra. For Google
use Automatic or Issuer and subject. Google offers no PAR and no logout
endpoint. Give Silo a Google Cloud project of its own, not
only a client ID of its own: Google keeps consent per project, and revoking
any app's access in a project ends the refresh tokens of every client in it,
which the plugin reads as a revocation.

**Linking and `login`.** Google
[cannot be asked to make a signed-in person log in again](https://developers.google.com/identity/siwg/security-bundle#authentication_time),
and it documents only the prompts `none`, `consent` and `select_account`. For
account linking, and when **Prompt** is set to `login`, the plugin asks Google
for its account picker (`select_account`) instead. The person picks the
Google Account, and Google may then reuse its session in that browser without
asking for the password again.

**Offline access.** Turn on **Request offline access** to send
`access_type=offline` (instead of `offline_access`, which Google does not
list and is reported to refuse). Leave **Prompt** on Provider default for
ordinary sign-ins so Google asks for consent only when needed; if a repeat
sign-in returns no refresh token, Silo keeps the stored one. With offline
access on, linking always asks for consent because a previous link may have
been removed while Google still remembers the permission.

Google can remember consent even when Silo has no working refresh token, for
example after turning on offline access, reinstalling the plugin, changing
client IDs, linking an account as an admin, completing consent on a sign-in
that failed before finishing, or after a token expires or is refused.
When starting sign-in, the plugin cannot tell whether Silo holds a working
token for the person. Because an ordinary repeat sign-in keeps any stored
token, an old token that Google has stopped accepting will fail its next
re-check, and within **Refresh token lifetime** that refusal ends even the
newly opened session.

For those accounts, set **Prompt** to `consent` until everyone affected has
signed in again, then switch back to Provider default (while `consent` is
set, switching accounts asks for consent too). A sign-in with explicit
consent replaces the stored refresh token; if Google still returns none, the
plugin drops the old token so Silo applies its session age limit instead.

Silo counts a refusal as unsupported, not as a revocation, when it lost the
answer to the re-check before it, for example because the plugin stopped
during that check.

**Lifetimes.** Enter `180d` as **Refresh token lifetime**: Google may end a
refresh token that goes unused for six months, and with Google the plugin
counts the lifetime from the last successful refresh, so a refusal within it
counts as a revocation for as long as the account is re-checked. Do not enter
more: the refusal of a token that Google ended for lack of use would then
count as a revocation too. On a revocation Silo ends the person's sessions
and deletes their API keys. With the lifetime blank, a refusal counts as a
revocation only if Google reported a lifetime for the token. Otherwise each
session ends at Silo's age limit, counted from the sign-in that opened it, so
a session already older than that ends at its next refresh. An account
without password sign-in also loses its API keys and Audiobookshelf sessions
once that long has passed since its last Google sign-in or successful
re-check.

Leave **Refresh token absolute lifetime** blank unless the project has user
type External, is in Testing status, and requests scopes beyond `openid`,
`email`, and `profile` (or their Google userinfo equivalents). In that case,
set it to `7d` because
[Google expires those refresh tokens seven days after consent](https://support.google.com/cloud/answer/15549945?hl=en).
The plugin records this cap on each Google token when saving or re-checking
it, so a marked token stays protected even after the setting is cleared.

The cap has a cost. While it is set, a refusal more than seven days after a
person's last consent counts as expiry, so a revocation after that goes
unnoticed until Silo's age limit. After publishing the project or reducing
its scopes, keep the cap for one more day (or for Silo's re-check interval
plus an hour, if that is longer), so that every account Silo is re-checking
has its token marked, and then clear it. Silo does not show which tokens are
marked. A token saved before the cap was
entered stays unmarked if Silo does not re-check its account while the cap
is set, as with an account that has no session and no API key. If Google has
ended that token when the person signs in again, its refusal within
**Refresh token lifetime** reads as a revocation and ends the new session
once.

**Token limits.** Google keeps at most 100 refresh tokens per Google Account
and client ID, and past that it drops the oldest without warning. It also
has a larger limit per account across all clients. A token dropped within
the lifetime reads as a revocation and signs the person out.

**Restrictions.** Google can refuse a refresh because a Workspace
administrator restricted a service Silo asks for (`admin_policy_enforced`),
because the Google Cloud project is limited to one organization
(`org_internal`) or, by public reports, because the account is restricted
(`access_denied`). The plugin then answers that it cannot check the account,
so its sessions end at Silo's age limit, and keeps the token in case the
restriction is lifted. If Google has revoked the token by then, the next
refusal counts as a revocation within **Refresh token lifetime**.

For clients requesting the Cloud Platform scope, a
[Google Cloud session policy](https://developers.google.com/identity/protocols/oauth2#expiration)
can require a fresh sign-in. When Google returns `invalid_grant` with
`invalid_rapt` or `rapt_required`, the plugin drops the refresh token so Silo
applies its session age limit. To restore account re-checks, the person needs
a sign-in with consent (see **Offline access** above).

## Dependency Model

This repository consumes `github.com/Silo-Server/silo-plugin-sdk` as a normal
Go module dependency. CI and release builds run with `GOWORK=off` and expect
the SDK version in [go.mod](go.mod) to resolve from a published semver tag.
To work on the SDK and plugin together, use a local `go.work` file.

## Development

```sh
make test       # go test ./...
make vet
make lint       # golangci-lint
make build      # ./plugin
make build-all  # dist/plugin-<os>-<arch> for darwin/arm64, freebsd/amd64, freebsd/arm64, linux/amd64, linux/arm64
```

`internal/oidctest` runs an in-process OpenID provider over TLS for the tests.
It covers the quirks listed above: userinfo-only claims, group claim shapes,
key rotation, every accepted signature algorithm including HS256 and
ML-DSA, refresh token rotation, missing endpoints, a PAR endpoint with
single-use, expiring request URIs, and Google's offline access as Google
documents it (`access_type=offline`, refresh tokens only with consent, no
new refresh token on refresh).

The ID token algorithms the plugin knows live in one table,
`signatureAlgorithms` in `internal/oidc/algorithms.go`. Parsing, the accepted
list, key selection, the connection test, and refusal messages all read it.
To accept another algorithm that go-jose verifies with a key from the
provider's JWKS, add its row; `TestEveryAlgorithmVerifies` then fails until
`newSigningKey` in `internal/oidctest` can make a key for it and
`keyTypeFits` in `internal/oidc/client.go` has a case for that key's type. An algorithm
verified with the client secret, such as HS384 or HS512, needs more than a
row: a longer minimum secret than HS256's 32 bytes, a label and description
for the `allow_hs256` setting that name it (keep the key, or saved values are
lost), and client-secret signing for it in the test provider.

To try a build against a Silo server, upload the binary on the server's plugin
page; Silo reads the manifest with `./plugin manifest`.

## Releases

Releases are signed with GitHub artifact attestations. [CONTRIBUTING.md](CONTRIBUTING.md#release)
describes how maintainers cut a release and how to verify a downloaded binary.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for eligibility and validation.
Maintainers and eligible contributors can submit bug fixes without a new issue.

## License

`silo-plugin-auth-oidc` is licensed under `AGPL-3.0-or-later`. See
[LICENSE](LICENSE).
