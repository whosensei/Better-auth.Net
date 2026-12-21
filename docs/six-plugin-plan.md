# Six-plugin implementation plan

Planning baseline is the local Better Auth 1.7.30 snapshot and the .NET preview 13 working tree. No implementation is implied. Scope includes all six plugins, their host APIs, persistence, demo paths and regression tests. Generic OAuth is client integration. Running an OAuth authorization server is a separate plugin.

## 0. Freeze the contract before changing behavior

Inventory every test and option in the linked upstream directories, including parameterized cases and nested provider suites. Track each in a case ledger with upstream test, expected result, .NET test, HTTP and native applicability, status, and rationale for any deviation. Compare routes, methods, payloads, error codes, response headers, cookie effects and database state. Use the [operation review](operation-parity.md), [MFA review](mfa-standards.md) and [enterprise review](enterprise-parity.md) for local invariants. An approved difference must remain visible. Missing functionality stays open.

Keep each registration optional. Preserve existing hosts when disabled. Validate the HTTPS host and bind the tenant before selecting policy. Keep guest, API key, platform, impersonation, provider grants and application credentials separate. Trace HTTP, direct services, ASP.NET authentication and plugin dispatch. Queue cookie and credential headers until commit. Never place credentials in logs or audit payloads.

## 1. [CAPTCHA](../better-auth-main/packages/better-auth/src/plugins/captcha)

- Inspect Auth.AspNetCore native dispatch and PluginRunner together. IPluginGuard alone cannot cover all credential operations. Add a shared pre-operation check with tenant policy, operation identity, trusted request context and cancellation. Protect email registration, email login and password reset requests by default. Support custom protected operations, including username login when enabled. Define explicit trusted server calls and prevent alternate public entry points bypassing verification.
- Accept x-captcha-response. Implement Turnstile, Google reCAPTCHA, hCaptcha, CaptchaFox and Vercel BotID. Match provider-specific inputs, score and site checks, endpoint overrides and error handling. Prototype BotID's runtime integration early, with a trusted host adapter if required. Never trust a browser-supplied verification verdict.
- Test success and rejection for each provider, missing response, malformed provider data, timeout at ten seconds, cancellation, network failure, tenant overrides and excluded routes. Confirm denial precedes identity writes and delivery. Use stub transports plus a real demo widget with test credentials.

## 2. [Username](../better-auth-main/packages/better-auth/src/plugins/username)

- Add nullable normalized and display usernames with a filtered unique index on tenant and normalized value. Define collation and normalization consistently. Existing accounts remain valid. No automatic derivation from email. Test upgrades and simultaneous claims.
- Cover registration, profile and administrator edits, response projections, /is-username-available and /sign-in/username. Match default 3–30 length, character rules, custom validators, normalization switches, display handling and validation order. Define clear, rename and reuse behavior.
- Resolve the local user then share password verification, throttling, lockout, email verification, expiry, suspension, MFA, session policy and audit. Test casing, invalid input, duplicates, concurrent rename, identical names across tenants, generic login failures, CAPTCHA and MFA handoff.

## 3. [Bearer](../better-auth-main/packages/better-auth/src/plugins/bearer)

- Extend SessionReader, SessionHandler, WebClient and native operation binding with a common credential resolver before hooks. Distinguish opaque session credentials, signed wrappers and application JWTs unambiguously. Validate with the existing tenant-scoped live session query. Never retry a failed JWT as another token kind.
- Add opt-in set-auth-token on successful session writes, exposure to explicitly trusted origins, signature enforcement, encoding and signing-secret rollover. Cover unsigned mode and cookie naming compatibility within host-only cookie constraints. Never emit on rollback, logout, incomplete MFA or an unrelated cookie write.
- Test bearer alone, cookie alone, matching credentials, conflicting live sessions even for one user, stale cookie with live bearer, malformed, revoked, expired and cross-tenant inputs, refresh, logout and repeated dispatch. Preserve strict rejection for existing JWT hosts. Upstream permits live-cookie fallback for invalid session bearers. Specify an explicit compatibility mode limited to session bearer endpoints where credential type is unambiguous. Document any residual difference.

## 4. [Multi Session](../better-auth-main/packages/better-auth/src/plugins/multi-session)

- Build on the credential resolver and SessionIssuer. Propose a protected host-only device cookie backed by tenant-scoped device membership in SQL. Use opaque selectors and validated device possession. Compare with upstream signed per-session cookies and token selectors before freezing the public contract. Never expose reusable secrets in account lists.
- Implement /multi-session/list-device-sessions, /multi-session/set-active and /multi-session/revoke. Register only completed sign-ins across password, username, passwordless, social and SSO flows. Cover the default five-session limit, duplicate users, stale entries, active removal and replacement, last removal, and sign-out of all sessions associated with this device. Preserve unrelated devices.
- Recheck live policy on list and switch. Test two browsers, two tenants, MFA changes, suspended users, concurrent switch/revoke, expiry, cookie secret rotation, and explicit bearer conflicts. Ensure browser state and cached profiles change together.

## 5. [JWT](../better-auth-main/packages/better-auth/src/plugins/jwt)

- Extend Auth.Jwt alongside the current HS256 application access and refresh contract. Add authenticated /token, configurable public /jwks, optional set-auth-jwt on session reads, and trusted server sign and verify APIs. Cover payload and subject callbacks, issuer, audiences, expiration, signing overrides, custom adapters, remote keys, custom signing and session cookie cache behavior. Keep arbitrary signing unavailable to anonymous callers.
- Add tenant-scoped key storage, protected private material or external key references, key IDs, concurrent initialization, scheduled rotation and grace periods. Publish public keys only. Test multi-instance rollover, cache refresh, retirement, stale keys, tenant boundaries and existing token continuity. Document offline verification freshness versus live session revocation.
- Verify library and deployment support early for EdDSA/Ed25519, ES256/384/512, RS256, PS256 and ML-DSA-44/65/87. Use maintained implementations and external interoperability fixtures. Track unsupported runtime combinations explicitly. Test multiple simultaneous algorithms, wrong issuer, audience, algorithm, key, expired tokens and protected claim overrides.

## 6. [Generic OAuth](../better-auth-main/packages/better-auth/src/plugins/generic-oauth)

- Replace TenantProviders' fixed Google/Microsoft enumeration with a tenant registry. Preserve existing provider identifiers, stored account bindings and policy hashes. Check SQL length constraints, admin enablement, token services and session revalidation. Reuse enterprise OIDC validation where appropriate without coupling optional packages.
- Cover explicit endpoints and discovery, authorization code and PKCE, state, nonce, query and form_post callbacks, provider authentication, scopes, prompts, custom parameters and headers, token exchange, user info and profile callbacks, subject selection, ID token verification and direct sign-in, IdP initiation, refresh and logout. Review upstream relaxed settings individually against tenant and identity invariants.
- Exercise registration restrictions, verified email rules, linking, unlinking, invitation, provisioning, MFA and provider disablement. Test callback replay, issuer or tenant mismatch, configuration changes mid-flow, untrusted redirects and discovery destinations. Preserve Google/Microsoft regression coverage.
- Include all ten presets with provider fixtures for Auth0, Gumroad, HubSpot, Keycloak, LINE, Microsoft Entra ID, Okta, Patreon, Slack and Yandex. Run live Keycloak separately. Record which other providers received live checks.

## Delivery and release gates

1. Start JWT runtime and BotID feasibility checks during phase 0. CAPTCHA and Username share credential dispatch. Bearer precedes Multi Session. JWT issuance and OAuth callbacks must use the completed-session rules. Re-run the combined flows after phase 6.
2. Use separate forward EF migrations for username, device membership if selected, and local signing keys. Inspect provider schema before deciding on an OAuth migration. Test fresh and upgraded disposable SQL Server databases, tenant constraints, concurrent operations and pending model changes. Document rollout, key persistence, backup and downgrade limits.
3. Update public contracts, registrations, samples, package consumer, README, host guide and Mintlify per feature. In the demo, review both the Next.js route and backend helper. Allowlist required headers and paths, keep token response headers off ordinary browser flows, and verify multi-cookie propagation. Exercise direct API clients separately.
4. Run unit, plugin, architecture and SQL integration suites, demo web build and Playwright against running API and web servers. Include username plus CAPTCHA plus MFA, OAuth as a second account, session switching and logout, bearer revocation, and JWT rotation. Run the Keycloak release wrapper, package consumer, coverage gates and Mintlify validation. Record actual results and skips in verification evidence.
5. Close each plugin only when every upstream case and public option has a disposition, local denial and isolation tests pass, host setup is documented, and remaining differences are explicit. Report feature completion and exact upstream compatibility separately.
