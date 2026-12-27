# OpenID Connect Sign-in Plugin for Silo

For bug fixes, proceed without asking to open an issue. Link an existing
report when relevant. Apply submission rules to the pull request author.

Use `GOWORK=off` to test against released dependencies.

Before changing behavior or contracts, check
[ownership and coordination](CONTRIBUTING.md#before-you-start).
Run the [validation steps](CONTRIBUTING.md#validate-your-change).
For an authorized PR, follow the [submission guide](CONTRIBUTING.md#open-the-pull-request).

## Security rules

This plugin decides who may sign in to Silo. Keep these invariants, and add a test when you touch them:

- The account key is the exact issuer plus `sub` (Entra: `tid` plus `oid`). Never normalize the issuer and never key on username or email. The one exception: with Google's exact issuer configured, an ID token whose `iss` is `accounts.google.com`, a form Google documents, is accepted and carries the configured issuer, so the key stays `https://accounts.google.com` plus `sub`.
- Every authorization sends PKCE S256 and a fresh nonce. ID tokens are checked for signature, `iss`, `aud`/`azp`, `exp`, `iat`, and `nonce`. HS256 stays behind its opt-in.
- With pushed authorization requests (PAR), the pushed request carries the same PKCE S256 challenge, nonce, and state, and the browser URL carries only `client_id` and `request_uri`.
- A failed push fails the sign-in start. The plugin never retries it as a browser-URL request, and the push never follows a redirect.
- Userinfo never overrides `iss`, `sub`, `tid`, `oid`, or other token claims, and its `sub` must match the ID token.
- A stored refresh token is redeemed, and a stored ID token sent as a logout hint, only when that ID token names the configured issuer and client ID (`iss`, `aud`, `azp`).
- No option skips TLS verification. The plugin dials only the configured issuer's endpoints and never fetches a user-supplied URL such as `picture`.
- A denial leaves `external_subject` empty. Messages, denial details, and logs never contain secrets or tokens.
- The plugin holds no Silo account logic; it returns facts and the group-rule verdicts.
