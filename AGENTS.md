# OpenID Connect Sign-in Plugin for Silo

Read [README.md](README.md) for ownership and [CONTRIBUTING.md](CONTRIBUTING.md)
for the build and validation steps before changing this repository. Use
`GOWORK=off` for final checks against released dependencies.

## Security rules

This plugin decides who may sign in to Silo. Keep these invariants, and add a test when you touch them:

- The account key is the exact issuer plus `sub` (Entra: `tid` plus `oid`). Never normalize the issuer and never key on username or email.
- Every authorization sends PKCE S256 and a fresh nonce. ID tokens are checked for signature, `iss`, `aud`/`azp`, `exp`, `iat`, and `nonce`. HS256 stays behind its opt-in.
- With pushed authorization requests (PAR), the pushed request carries the same PKCE S256 challenge, nonce, and state, and the browser URL carries only `client_id` and `request_uri`.
- A failed push fails the sign-in start. The plugin never retries it as a browser-URL request, and the push never follows a redirect.
- Userinfo never overrides `iss`, `sub`, `tid`, `oid`, or other token claims, and its `sub` must match the ID token.
- No option skips TLS verification. The plugin dials only the configured issuer's endpoints and never fetches a user-supplied URL such as `picture`.
- A denial leaves `external_subject` empty. Messages, denial details, and logs never contain secrets or tokens.
- The plugin holds no Silo account logic; it returns facts and the group-rule verdicts.

## Pull requests

Open a PR only when requested. Split changes that can ship separately.
Use a Conventional Commit title and explain the problem, fix and verification
in plain language. Follow [CONTRIBUTING.md](CONTRIBUTING.md) for evidence
and end with the AI disclosure, including exact model, harness and tools.
Keep private data and PR media out of git.

When asked to monitor a PR, use the host's watch mechanism. Verify new
feedback against the current head. Fix confirmed issues, explain dismissals
and check outstanding reviews as well as CI before handing back.
