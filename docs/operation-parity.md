# Better Auth 1.7.30 operation review

Static review of the local TypeScript snapshot against .NET preview 13. [Test inventory](upstream-tests.csv) tracks source suites separately. An operation can exist while important behaviours remain unmapped. This review covers the default API registry and selected overlapping plugins. It does not certify behavioural parity or review every optional plugin.

**Present** means the primary capability exists. **Partial** means some behaviour or configuration is missing. **Different** means the port uses a different contract or policy. **Missing** means there is no corresponding public operation. **Host** means the business application owns the decision. These labels describe source inspection, independent of test status.

## Optional counter storage

The [upstream limiter](../better-auth-main/packages/better-auth/src/api/rate-limiter/index.ts) and [tests](../better-auth-main/packages/better-auth/src/api/rate-limiter/rate-limiter.test.ts) support secondary storage. The .NET port keeps SQL Server as the default and offers [Auth.Redis](../better-auth-dotnet/docs/security.md#optional-redis-counters) for counters and opt-in read caches. It retains tenant and platform isolation, fixed request windows and generation-checked password resets. SQL remains authoritative for sessions and policy. The [upstream session tests](../better-auth-main/packages/better-auth/src/api/routes/session-authority.test.ts) cover cookie caches and secondary storage. The .NET cache holds protected display data and versioned tenant settings. [Read cache tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Security/RedisReadTests.cs) verify live SQL checks after policy edits and revocation. [Redis integration tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Security/RedisTests.cs) cover multiple hosts, expiry, outages and SQL command counts.

## API key and permission caching

The [upstream API key adapter](../better-auth-main/packages/api-key/src/adapter.ts) and [tests](../better-auth-main/packages/api-key/src/adapter.test.ts) cover secondary storage. The .NET port accepts a cached permission list only after checking the locked SQL key version. Each verification rechecks host grants and consumes quota in SQL. Application permission providers can supply a live revision for cached groups. Social and federation state retain a conditional SQL delete for single use. See [Redis feature tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Security/RedisFeatureTests.cs).

## Guest Access

**Different** by design. The upstream [anonymous plugin](../better-auth-main/packages/better-auth/src/plugins/anonymous/index.ts) creates a user and session and [tests account linking](../better-auth-main/packages/better-auth/src/plugins/anonymous/anon.test.ts). The .NET [Guest Access plugin](../better-auth-dotnet/docs/modules.md#guest-access) issues a separate tenant credential for public forms. It creates no user and cannot link or upgrade to a signed-in account. All explicitly enabled actions in that tenant share the credential. Guests can submit repeatedly until the session expires or is revoked. See [guest integration tests](../better-auth-dotnet/tests/Auth.IntegrationTests/GuestAccessTests.cs) and the [browser flow](../auth-demo/web/tests/guest.spec.ts).

## Decision queue

Review existing features before introducing new plugins. Each row below has a review group and resolution state. Discuss open rows individually. Record the chosen behaviour, rationale, migration impact and test names before closing a row. Local passing tests for a subset leave the remaining differences open. Review the 13 primary capabilities for case coverage too.

| Group | Discussion and exit criteria |
|---|---|
| A | Account ownership, linking and delegated consent. Decide provider trust, social-only unlinking, returned credentials and account selectors. Exercise both providers, mismatched owners and isolation |
| B | User lifecycle and passwords. Decide reauthentication, initial passwords, profile fields, deletion and revocation rules. Verify callbacks, failure cases and policy enforcement |
| C | Session policy. Decide remember-me, custom fields and account switching. Verify isolation across accounts, devices and hosts |
| D | MFA. Confirm upstream case coverage for recovery, expiry, replay and device trust |
| E | Administration. Decide administrator authority, timed suspensions, live session controls and impersonation. Verify actor attribution and denial cases |
| F | JWT and utilities. Decide key distribution, rotation, generic signing and HTTP compatibility. Verify issuer, audience and tenant binding |

### Preview 13 modules

See the [integration guide](../better-auth-dotnet/docs/modules.md), [SQL and protocol tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules) and [browser tests](../auth-demo/web/tests/passwordless.spec.ts). Each row remains open for full upstream case review.

| Upstream source | Implemented | Remaining differences |
|---|---|---|
| [Phone number](../better-auth-main/packages/better-auth/src/plugins/phone-number) | [Verified phone credentials](../better-auth-dotnet/docs/modules.md#phone-authentication), registration, OTP and password sign-in, linking, recovery, release, server consumption and provider verification | [Case review](phone-parity.md). Verified numbers only, confirmed changes, mandatory revocation and SQL-backed protected proofs. Host supplies delivery |
| [Magic links](../better-auth-main/packages/better-auth/src/plugins/magic-link) and [email OTP](../better-auth-main/packages/better-auth/src/plugins/email-otp) | One-time sign-in, registration, address verification and change, reset, MFA handoff | Fragment and explicit POST flow, no plaintext code retrieval, automatic callback redirects or server OTP generation endpoint |
| [API key](../better-auth-main/packages/api-key/src) | Personal and organization keys, named configurations, lifecycle, metadata, grants, expiry, usage, refill and request windows | Host owns organization membership and grants. No secondary storage or session emulation |
| [SSO](../better-auth-main/packages/sso/src) | Static and dynamic providers, DNS TXT verification, mapped directory identities, OIDC scopes, Basic and UserInfo, SAML attribute and NameID settings, SP and IdP initiated SAML, encrypted signed assertions and bidirectional POST logout | Host approves trust settings and supplies private keys. Only the documented cryptographic profile is accepted. Indexed logout matches the signed SessionIndex and includes unindexed sessions. Unindexed logout covers the subject and provider. [Onboarding](../better-auth-dotnet/docs/modules.md#enterprise-onboarding) supports trusted discovery and metadata import, signed requests, rollover, shared callbacks, automatic selection, repeat provisioning and managed updates |
| [SCIM](../better-auth-main/packages/scim/src) | Discovery, Users and Groups, enterprise schema, manager relationship, typed contact and role data, schema-validated writes, atomic User and Group PATCH, work-email lookup, membership deltas, paging, AND equality filters, field selection, ETags, multiple directories, transactional reconciliation, retention and reprovisioning | [Managed and configured directories](../better-auth-dotnet/docs/modules.md#managed-scim-connections), exact scopes, rotation, expiry and host OAuth verification. [Group-role mapping and transactional reconciliation](../better-auth-dotnet/docs/modules.md#scim-group-permissions) are opt-in. No arbitrary expression language or bulk |

[Keycloak interoperability](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/KeycloakInterop.cs) covers live OIDC and signed SAML sign-in. [Lifecycle tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/EnterpriseLifecycleTests.cs) cover registration, organization grants and SCIM. [SAML tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Modules/SamlLifecycleTests.cs) cover encrypted unsolicited assertions, replay and both logout directions.

### Preview 11 plugin independence

MFA and Social now use [portable contracts](../better-auth-dotnet/docs/using-services.md#portable-plugins). The reference host supplies routes, client state and session issuance. The SQL Server adapters own storage and locks. The dependency change does not close unrelated behavioural parity rows.

### Preview 10 verification and architecture

The [MFA case map](mfa-standards.md#behavioural-evidence) records SQL Server coverage and upstream-specific exceptions. The account lockout setting is independent of the challenge cap. Cookie publication follows successful operation completion. Auth.Security uses core contracts. MFA and social used host internals in preview 10. Preview 11 removes that dependency. No schema change since preview 9.

### Preview 9 two-factor verification

All ten operations have a .NET implementation. [Method and storage decisions](mfa-standards.md) explain the intentional differences. Apply FactorManagement before upgrading clients to the [named proof routes](../better-auth-dotnet/docs/using-services.md#two-factor-management). Pending challenges expire on upgrade. ManagementTests covers replacement, session binding, proof consumption and expiry. DirectServiceTests covers the server boundary. The inventory tracks outstanding case mapping separately.

### Preview 8 administration

The [administration guide](../better-auth-dotnet/docs/tenant-administration.md#user-administration) records the API contracts, host integration and differences from [upstream admin routes](../better-auth-main/packages/better-auth/src/plugins/admin/routes.ts). [Directory tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Administration/DirectoryTests.cs), [native tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Services/DirectServiceTests.cs) and [dashboard tests](../auth-demo/web/tests/administration.spec.ts) cover the main flows. The upstream suite has not been mapped case by case.

### Preview 6 development API decision

Use IApplicationTokenService for local JWT exchange and rotation and IProviderTokenService for delegated provider access. The application endpoints are POST /api/auth/application-tokens/exchange and POST /api/auth/application-tokens/refresh. The [route tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Sessions/ApplicationTokenTests.cs) check that the ambiguous POST paths are unmapped and that rotation rejects replay.

### Preview 5 change evidence

- Delegated token retrieval and refresh are in scope by user decision. Application JWT rotation remains independent. See [provider integration tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Social/ProviderTokenTests.cs), [direct service tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Services/DirectServiceTests.cs), [application rotation tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Sessions/ApplicationTokenTests.cs) and [grant protection tests](../better-auth-dotnet/tests/Auth.UnitTests/ProviderTokenTests.cs). Live consent and production key management need deployment validation.
- Existing roles and group membership remain host-owned by design. Hosts can explicitly map SCIM group IDs to application roles.

## Core

[Registry](../better-auth-main/packages/better-auth/src/api/index.ts#L232) · [Routes](../better-auth-main/packages/better-auth/src/api/routes) · [C# contracts](../better-auth-dotnet/src/Auth.Abstractions)

| Operation | Status | Port and follow-up | Review |
|---|---|---|---|
| signInSocial | Different | Built-ins and tenant Generic OAuth registry. Direct OIDC requires explicit opt-in, state and nonce. Host chooses scopes | A · [OAuth review](#generic-oauth) |
| callbackOAuth | Different | Browser relays query or form POST to social/complete. No caller-supplied redirect | A · [OAuth review](#generic-oauth) |
| getSession | Present | ISessionService.GetSessionAsync with tenant-bound lookup and opt-in sliding renewal. Unlike upstream updateAge, the default stays explicit and an absolute limit applies. See SessionBearerTests and UsernameTests | C · Verify cases |
| signOut | Present | IAuthService.SignOutAsync | C · Verify cases |
| signUpEmail | Partial | SignUpAsync requires a name. No per-login rememberMe or callbackURL | C · Open |
| signInEmail | Partial | SignInAsync has no rememberMe option | C · Open |
| resetPassword | Present | ResetPasswordAsync with a one-time code | B · Verify cases |
| verifyPassword | Missing | Internal password confirmation exists. No public current-user verification operation | B · Open |
| verifyEmail | Different | POST code confirmation instead of GET redirect | B · Open |
| sendVerificationEmail | Present | SendVerificationEmailAsync with a host email sender | B · Verify cases |
| changeEmail | Different | Explicit request and confirmation operations | B · Open |
| changePassword | Different | Always revokes sessions. No choice to keep other sessions | B · Open |
| setPassword | Missing | Upstream server-only first-password operation, distinct from changing or resetting a password | B · Open |
| updateSession | Missing | Additional session field updates. RefreshSessionAsync only renews credentials | C · Open |
| updateUser | Different | IAccountService.UpdateProfileAsync supports partial name and image updates. HTTPS images only. No custom fields | B · Verify cases |
| deleteUser | Different | RequestDeletionAsync requires opt-in, verified mailbox, reauthentication and email delivery. No immediate deletion | B · Verify cases |
| requestPasswordReset | Present | RequestPasswordResetAsync | B · Verify cases |
| requestPasswordResetCallback | Different | Code-based reset instead of redirect callback | B · Open |
| listSessions | Present | ListSessionsAsync for current user | C · Verify cases |
| revokeSession | Different | Public session ID instead of a session token | C · Open |
| revokeSessions | Present | RevokeAllSessionsAsync | C · Verify cases |
| revokeOtherSessions | Present | RevokeOtherSessionsAsync | C · Verify cases |
| linkSocialAccount | Different | Linking requires the original session, matching address and mailbox proof. No implicit account merges | A · [OAuth review](#generic-oauth) |
| listUserAccounts | Different | ILinkedAccounts.ListAsync returns local IDs, providers, link dates and scopes. Passwords live on the user record. Provider subjects stay hashed | A · Verify cases |
| deleteUserCallback | Different | ConfirmDeletionAsync accepts an expiring single-use POST code in a live owner session. No GET callback or redirect | B · Verify cases |
| unlinkAccount | Different | UnlinkAsync takes the local account ID. Requires ownership proof, keeps one usable method and invalidates all sessions | A · Verify cases |
| refreshToken | Different | IProviderTokenService.RefreshAsync exchanges a stored provider grant. Session required. Refresh secrets remain internal. IApplicationTokenService.RefreshAsync rotates local JWT credentials | A · Open |
| getAccessToken | Partial | IProviderTokenService.GetAccessTokenAsync supports tenant sessions and near-expiry refresh. No stateless account cookie or arbitrary server-side user selection | A · Open |
| accountInfo | Different | ILinkedAccounts.GetInfoAsync checks the live OIDC subject and returns selected fields. No raw provider payload | A · Verify cases |
| ok | Missing | Utility endpoint | F · Open |
| error | Different | Structured failures and demo UI instead of a built-in error page | F · Open |

### Account policy decisions

1. [Upstream linking](../better-auth-main/packages/better-auth/src/oauth2/link-account.ts) checks provider trust or email verification. [The port](../better-auth-dotnet/src/Auth.Social/Accounts/SocialAccounts.cs) requires a matching email and the original verified session. Non-authoritative addresses require a code in that browser. One connection per provider per user is supported.
2. [Upstream unlink](../better-auth-main/packages/better-auth/src/api/routes/account.ts#L500) and [the port](../better-auth-dotnet/src/Auth.Social/Services/LinkedAccountsHandler.cs) select by local account ID. The port requires password confirmation when usable or a social session under ten minutes old. Removing all sign-in methods is disallowed. The old names-only route and provider-name unlink contract were removed.
3. [Provider grants](../better-auth-dotnet/docs/using-services.md#application-and-provider-tokens) stay encrypted. The port checks signed refresh identities against issuer and subject and checks the Entra directory. It does not persist raw ID tokens or compare historical Microsoft object IDs. Server-side access by arbitrary user ID and refresh-secret export remain outside this contract.
4. [Upstream profile and deletion](../better-auth-main/packages/better-auth/src/api/routes/update-user.ts) also support custom fields, hooks and other confirmation modes. The port restricts edits to name and image, and requires explicit email proof for deletion. [Usage and migration](../better-auth-dotnet/docs/using-services.md#self-service-accounts) describe the database and caller changes.
5. Evidence includes [ownership and deletion tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Social/AccountManagementTests.cs), [native audit tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Services/DirectServiceTests.cs), [token tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Social/ProviderTokenTests.cs) and [browser tests](../auth-demo/web/tests/profile.spec.ts). Provider responses are simulated. Live consent and full upstream case coverage remain open.

## Optional plugins

[Admin](../better-auth-main/packages/better-auth/src/plugins/admin/admin.ts) · [Two-factor](../better-auth-main/packages/better-auth/src/plugins/two-factor) · [Multi-session](../better-auth-main/packages/better-auth/src/plugins/multi-session/index.ts) · [JWT](../better-auth-main/packages/better-auth/src/plugins/jwt/index.ts)

| Operation | Status | Port and follow-up | Review |
|---|---|---|---|
| setRole | Host | Roles and groups remain application-owned | E · Host decision |
| getUser | Present | GetUserAsync by tenant and user ID | E · Verify cases |
| createUser | Present | Platform user provisioning | E · Verify cases |
| adminUpdateUser | Different | UpdateUserAsync accepts name, image, email and verification status. Only explicitly supported fields can be written | E · Verify cases |
| listUsers | Different | UserQuery supports search, exact email, status, verification, membership, MFA, order and paging. No arbitrary schema operators | E · Verify cases |
| listUserSessions | Present | ListSessionsAsync returns currently valid sessions with safe metadata | E · Verify cases |
| unbanUser | Present | ReactivateUserAsync requires a new login | E · Verify cases |
| banUser | Different | SuspendUserAsync supports timed and indefinite blocks. A timed block requires a reason. Expiry is evaluated during access | E · Verify cases |
| impersonateUser | Different | ImpersonateAsync creates a delegated session tied to the platform login for opted-in host endpoints | E · Verify cases |
| stopImpersonating | Different | StopImpersonationAsync ends the delegated identity. Platform cookie stays on the admin host | E · Verify cases |
| revokeUserSession | Different | RevokeSessionAsync selects a local session ID under its owner and tenant | E · Verify cases |
| revokeUserSessions | Present | Administrator can revoke all sessions for a user | E · Verify cases |
| removeUser | Present | DeleteUserAsync deletes the tenant identity with cascading authentication data | E · Verify cases |
| setUserPassword | Different | SetPasswordAsync enforces password policy and revokes all sessions and trusted devices | E · Verify cases |
| userHasPermission | Host | Exact action IDs and host permission provider | E · Host decision |
| enableTwoFactor | Present | EnableAsync with proof before activation | D · Verify cases |
| disableTwoFactor | Different | DisableAsync requires a second proof and checks tenant and provider requirements | D · Verify cases |
| generateTOTP | Present | ITwoFactorServerService.GenerateTotpAsync | D · Verify cases |
| getTOTPURI | Present | GetTotpUriAsync with owner confirmation | D · Verify cases |
| verifyTOTP | Present | verify-totp via VerifyAsync with single-use time steps | D · Verify cases |
| sendTwoFactorOTP | Present | SendOtpAsync to a verified mailbox | D · Verify cases |
| verifyTwoFactorOTP | Present | verify-otp via VerifyAsync | D · Verify cases |
| verifyBackupCode | Present | verify-backup-code via VerifyAsync including sessionless sign-in proof | D · Verify cases |
| generateBackupCodes | Present | GenerateBackupCodesAsync replaces the set atomically | D · Verify cases |
| viewBackupCodes | Different | ITwoFactorServerService.ViewBackupCodesAsync requires the confirmed current owner | D · Verify cases |
| listDeviceSessions | Different | Opt-in protected tenant cookies. At capacity revoke the oldest held login | C · [MultiSessionTests](../better-auth-dotnet/tests/Auth.IntegrationTests/Sessions/MultiSessionTests.cs) |
| setActiveSession | Different | Public session ID plus a held cookie, including when the active cookie is missing | C · [MultiSessionTests](../better-auth-dotnet/tests/Auth.IntegrationTests/Sessions/MultiSessionTests.cs) |
| revokeDeviceSession | Different | Select by public ID and held cookie. Removing the active session selects the first live slot | C · [MultiSessionTests](../better-auth-dotnet/tests/Auth.IntegrationTests/Sessions/MultiSessionTests.cs) |
| getJwks | Present | Configurable GET /jwks publishes public keys through their grace period | F · [JWT cases](#tenant-jwt-plugin) |
| getToken | Present | GET /token requires a live tenant session. Session header issuance is optional | F · [JWT cases](#tenant-jwt-plugin) |
| signJWT | Different | Trusted IJwtServerService.SignJwtAsync reserves identity and time claims | F · [JWT cases](#tenant-jwt-plugin) |
| verifyJWT | Different | IJwtServerService.VerifyJwtAsync enforces tenant and issuer policy and returns a typed failure on rejection | F · [JWT cases](#tenant-jwt-plugin) |

## Review procedure

Compare registry names, including server-only functions, before signing off each capability. Link a positive test, denial test, tenant isolation test and intentional deviations for each applicable behaviour in the test inventory. Track unimplemented variants on the [roadmap](port-design.md). Respect existing scope exclusions.

## Google reCAPTCHA

The [Google handler](../better-auth-main/packages/better-auth/src/plugins/captcha/verify-handlers) and [upstream tests](../better-auth-main/packages/better-auth/src/plugins/captcha/captcha.test.ts) informed the [host integration](../better-auth-dotnet/docs/host-integration.md#optional-google-recaptcha). Only Google is implemented. The port uses a fixed Google endpoint, opt-in remote address, exact operation paths and a 503 outage response. Configuring a v3 action requires a score. Detached native clients and platform operations are outside the browser check. See [provider tests](../better-auth-dotnet/tests/Auth.UnitTests/Security/GoogleRecaptchaTests.cs) and [HTTP tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Security/RecaptchaTests.cs).

## Username

Reviewed [upstream implementation](../better-auth-main/packages/better-auth/src/plugins/username/index.ts), [plugin cases](../better-auth-main/packages/better-auth/src/plugins/username/username.test.ts) and [admin cases](../better-auth-main/packages/better-auth/src/plugins/admin/admin-username.test.ts). See [host configuration](../better-auth-dotnet/docs/host-integration.md#username-sign-in) and [SQL integration cases](../better-auth-dotnet/tests/Auth.IntegrationTests/UsernameTests.cs).

| Behavior | .NET evidence |
|---|---|
| Canonical and display fields, availability, normalized duplicates, session ownership and rename | TenantIsolationRenameAndSessionOwnership, ConcurrentClaimsHaveOneWinner, [browser flow](../auth-demo/web/tests/username.spec.ts) |
| Validation errors, inference, disabled display storage, custom length, pre/post normalization and case-sensitive mode | ValidationIsShared, CustomValidationAndDisplayOnlyRegistration, CustomLengthsAndInferredDisplayName |
| Immutability including first assignment, normalized empty strings and bearer callers | NativeClientCanAssignOnceAndAuthenticate, ApplicationBearerCannotBypassImmutableName, TenantIsolationRenameAndSessionOwnership |
| Admin create and edit, same owner, duplicates, invalid names and partial updates | AdminNamesAndDuplicateProfileChangesAreTenantScoped, [admin browser flow](../auth-demo/web/tests/administration.spec.ts) |
| Password limits and verification order, encoded callbacks, shared lockouts and MFA completion | VerificationAndPolicyAreCheckedAfterPassword, EmailAndUsernameShareOnePasswordBudget, MfaDelaysCallbackAndHonorsSessionCookieChoice |
| Provider profile mapping and bot checks | [UsernameMappingOnlyAppliesToNewSocialProfiles](../better-auth-dotnet/tests/Auth.IntegrationTests/Social/SocialTests.cs), [EmailOperationsRequireProofBeforeWriting](../better-auth-dotnet/tests/Auth.IntegrationTests/Security/RecaptchaTests.cs) |

The tenant host scopes every lookup and unique key. Platform administrators have separate email credentials. The canonical credential is the local user's password hash. Optional username login uses the existing session cookie and application bearer scheme. Raw session tokens stay out of JSON. Only local callback paths are accepted and redirect metadata is deferred until MFA completes. Host-managed email confirmation links use an encoded fragment and POST verification. The port uses fixed SQL columns and typed response fields. Disabling display storage skips writes and validation. Usernames are independent of the display name, permissions and directory membership.

## Session Bearer

Reviewed the [upstream plugin](../better-auth-main/packages/better-auth/src/plugins/bearer/index.ts) and [bearer suite](../better-auth-main/packages/better-auth/src/plugins/bearer/bearer.test.ts). See [host setup](../better-auth-dotnet/docs/host-integration.md#session-bearer-transport), [unit tests](../better-auth-dotnet/tests/Auth.UnitTests/SessionBearerTests.cs), [SQL tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Sessions/SessionBearerTests.cs) and the [direct API and browser test](../auth-demo/web/tests/bearer.spec.ts).

| Upstream behavior | .NET coverage |
|---|---|
| Sign-in header, session reads, list, server actions, unsigned values, scheme casing, spacing and URL encoding | SignedAndRawCredentialsWorkAcrossSessionEndpointsAndProtectedRoutes, NativeClientAndTenantOptIn |
| Matching sessions, conflicting users or two sessions for one owner, revoked credentials and stale cookies | DifferentLiveCredentialsRejectBeforeWritesEvenForOneOwner, ExpiredSessionCannotBeRenewedAndLiveCookieWins |
| Invalid bearer, custom prefix, signature enforcement and signing key changes | SignaturePolicyCookiePrefixAndRollover, AcceptsEncodedAndDecodedSignaturesAndRotatesKeys |
| Normalize before plugin work and preserve selection across authentication and service dispatch | ConflictPrecedesPluginGuardAndOriginsStillApply, SignedAndRawCredentialsWorkAcrossSessionEndpointsAndProtectedRoutes |
| Header merging and session issuance boundaries | PublishingMergesExposedHeadersAndClearingRemovesTheCredential, NoHeaderOnRollbackOrUnfinishedMfa |
| Application JWT separation | JwtRemainsSeparateAndCannotUseCookieFallback |

Normalization uses operation state and a request-local selection. The host's raw HTTP headers remain unchanged. There is no TypeScript cookie cache or secondary-storage-only mode in this port. Each operation rechecks the selected session in tenant-scoped SQL. The adapter retains __Host- cookies, reserves compact JWTs for the JWT codec and leaves SCIM directory credentials separate. Strict signature mode also rejects unsigned cookies. The signed header is intended for sessions issued by this .NET host.

## Multi-session

[Upstream cases](../better-auth-main/packages/better-auth/src/plugins/multi-session/multi-session.test.ts) and [rotation](../better-auth-main/packages/better-auth/src/plugins/multi-session/secret-rotation.test.ts) map to [MultiSessionTests](../better-auth-dotnet/tests/Auth.IntegrationTests/Sessions/MultiSessionTests.cs) and the [browser flows](../auth-demo/web/tests/sessions.spec.ts).

| Behavior | .NET decision and coverage |
| --- | --- |
| Remember, list and switch | SessionIssuer saves completed logins. Each fixed cookie slot uses ASP.NET Core Data Protection scoped to the tenant and slot. The public GUID selects a held session. OnlyHeldTenantSessionsCanBeActivatedOrRevoked covers missing primary cookies, invalid proofs, tenant boundaries, no-store and fallback. |
| Storage and capacity | SessionReader checks SQL directly on each call. Cache eviction cases have no separate cache path here. ReplacementCapacityAndSignOutInvalidateSavedCopies and DefaultLimitKeepsFiveAccountsAndSignOutPreservesOtherDevices cover replacement and revocation. At capacity the oldest session is revoked so the newest login remains switchable. |
| Stale access | PolicyAndExpiryAreRecheckedBeforeSwitching, SuspendedAccountCannotBeListedOrSelected and ConcurrentSwitchCannotRestoreRevokedSessionOrAffectAnotherBrowser exercise live policy and revocation. |
| Credentials and rotation | NativeClientCanSwitchSignedCookiesButExplicitBearerCannotSelectAccounts separates device possession from bearer credentials. RetainedProtectionKeysAllowSignOutAcrossRotation uses the host key ring. Keep prior decryption keys through the session lifetime. |

## Tenant JWT plugin

[Upstream](../better-auth-main/packages/better-auth/src/plugins/jwt) maps to [JwtPluginTests](../better-auth-dotnet/tests/Auth.IntegrationTests/Sessions/JwtPluginTests.cs), [JwtTests](../better-auth-dotnet/tests/Auth.UnitTests/JwtTests.cs) and the [Studio interoperability check](../auth-demo/web/tests/jwt.spec.ts).

| Upstream cases | .NET contract and coverage |
| --- | --- |
| jwt.test.ts | SessionTokenAndHeaderRequireLiveLoginAndPublicKeysContainNoSecrets covers opt-in routes, custom discovery path, public key fields, authenticated token issuance, header exposure, issuer, audiences and application-token separation. SessionExpiryCapsAssertionsAndProtectedClaimsCannotBeOverridden checks expiry and reserved claims. RevocationDuringExternalSigningBlocksBothTokenAndSessionHeader rechecks SQL after signing. This host has no session cookie cache. |
| multi-alg.test.ts | EveryAlgorithmSupportsPinnedKeysAndRejectsWrongTenantAndModifiedSignatures covers all ten algorithm labels, tenant isolation and key selection. RemoteSignerAndVerifierUseOnlyConfiguredIssuerAudienceAndKeys uses host callbacks for remote discovery and signing. |
| rotation.test.ts | ConcurrentReplicasRotateOnceAndHonorExpiryAndGrace covers initial SQL locking, rollover, old-key verification and retirement. InvalidExternalSignatureAndUnavailablePrivateKeyFailClosed checks key availability. Keys use a new tenant-scoped schema with explicit algorithms and deadlines. No TypeScript legacy key import or shared key cache is assumed. |
| sign-overrides.test.ts | Public callers cannot supply signing inputs. Server code can pin a live ID or choose a configured algorithm and audience, and shorten the lifetime. Unknown IDs, mismatched algorithms and overrides of registered identity or time claims fail. |

The library defaults to a minimal payload and disables the session response header unless enabled. Verification accepts the plugin's compact JWT profile and rechecks the configured key source. The bearer authentication scheme continues to use session-backed access tokens. See [host configuration](../better-auth-dotnet/docs/host-integration.md#publicly-verifiable-tenant-jwts) for expiry and revocation semantics.

## Generic OAuth

The [upstream plugin](../better-auth-main/packages/better-auth/src/plugins/generic-oauth/index.ts) uses shared social operations. The port extends Auth.Social and keeps its same-origin frontend callback contract. [Host configuration](../better-auth-dotnet/docs/host-integration.md#generic-oauth) covers the API and migration. This is client login to an external provider. It does not host an OAuth authorization server.

The ranges refer to the [1.7.30 test suite](../better-auth-main/packages/better-auth/src/plugins/generic-oauth/generic-oauth.test.ts). They group variants of the same contract. See [SQL provider cases](../better-auth-dotnet/tests/Auth.IntegrationTests/Social/GenericOAuthTests.cs), [preset cases](../better-auth-dotnet/tests/Auth.UnitTests/GenericOAuthTests.cs) and [Studio browser cases](../auth-demo/web/tests/social.spec.ts).

| Upstream cases | Port decision and local evidence |
| --- | --- |
| 50–1168, logout, state, login, credentials and refresh | GenericDiscoveryBindsSessionProfileLogoutAndTenantPolicy and PlainOAuthUsesNumericIdentityBasicAuthenticationAndProtectedRefresh. Provider logout returns a configured URL. The caller signs out locally. State lives in SQL with a browser proof. Data Protection secures provider grants. Stateless JWE account cookies are outside the SQL contract. |
| 1169–1720, registration, linking, callbacks and failure handling | DisableSignUp and DisableImplicitSignUp work alongside invitations and local restrictions. DirectTokenRequiresExplicitOptInFreshNonceAndSignUpConsent exercises sign-up consent. Account ownership stays explicit. Existing [linking tests](../better-auth-dotnet/tests/Auth.IntegrationTests/Social/AccountManagementTests.cs) cover the shared service. Hosts render failures rather than forwarding arbitrary error redirects. |
| 1721–3102, account identity and profile mapping | Plain OAuth uses id before sub and supports integer IDs. MapProfile can select a custom stable identity. OIDC requires signed sub and matching UserInfo sub. Missing or mismatched identity fails closed. UserInfo without a sub cannot establish an OIDC binding. No email auto-link or automatic overwriting of existing user profiles. |
| 3103–3950, provider helpers | PresetsUseDistinctProviderIdsAndNormalizeProviderProfiles covers ten presets. GenericKeycloakInterop uses a live realm. Entra requires a single directory GUID. HubSpot needs a host-supplied introspection transport. |
| 3951–4687, custom token exchange, duplicate IDs, state, scopes and client authentication | Exchange supports nonstandard transports. Built-in requests use POST and HTTP Basic or body credentials. Public clients and built-in client assertions are outside the generic client contract. The [unsafe configuration tests](../better-auth-dotnet/tests/Auth.UnitTests/GenericOAuthTests.cs) cover reserved IDs and parameters. Duplicate IDs fail configuration. Scopes and display labels are host-owned. |
| 4688–4943, IdP initiation and profile validation | AllowIdpInitiated permits an exact issuer hint on a new start. The frontend handles initiation. Stateless unsolicited responses never issue sessions. Hosts can validate profile shape in MapProfile. |
| 4944–6129, verified ID tokens and explicit endpoints | GenericDiscoveryAndCallbackRejectUntrustedOriginsChangedPolicyAndIdentityMismatch and DirectTokenRequiresExplicitOptInFreshNonceAndSignUpConsent. Verification, single client audience, nonce and PKCE are mandatory for OIDC sign-in. Direct tokens never import browser-supplied provider access credentials. No decode-only mode. |
| 6130–6638, discovery headers, retry, recovery and changing algorithms | Discovery runs on demand. Transport failures do not prevent another provider from starting. Discovery headers apply to the configured discovery URL and same-origin JWKS. No redirect following, popup route or automatic algorithm change. Public JWKS must be readable independently. |
| 6639–7531, symmetric ID tokens and verified mailbox claims | HS256, HS384 and HS512 use a dedicated pinned mode with at least 32, 48 or 64 secret bytes. Direct submission is disabled. Only literal JSON true from a trusted profile source bypasses local confirmation. |
| 7532 onward, dynamic base URLs | Fixed tenant or provider callback URLs replace dynamic composition. The Studio test exercises an explicit form POST relay and MFA with a second account. |

No live checks were made against the other nine presets. The TypeScript suites and real provider consent, secret rotation and browser-driven provider logout remain separate interoperability work.
