# Auth .NET in-process services

Use [Guest Access](modules.md#guest-access) to opt selected lookups and form submissions into temporary visitor access.

For [phone authentication](modules.md#phone-authentication), register `AddPhoneNumber` from Auth.Passwordless with an SMS sender. Use `IPhoneNumberService` for OTP verification, phone and password sign-in, recovery and number changes.

Configure [SCIM group permissions](modules.md#scim-group-permissions) to map trusted groups to service actions and reconcile host grants in the same SQL transaction. See [managed SCIM connections](modules.md#managed-scim-connections) for the SQL upgrade, administrator policy, scoped grants, credential rotation and retirement.

See [enterprise onboarding](modules.md#enterprise-onboarding) for IEnterpriseService sign-in selection and callbacks, OIDC discovery, SAML metadata, IProviderManagement updates and transactional provisioning.

Reference Auth.AspNetCore for dependency injection and SQL Server, plus the plugin packages you use. Auth.Abstractions contains the public contracts and has no dependency on ASP.NET Core or EF Core. The bundled host uses .NET 10 and the ASP.NET Core shared framework. Apply SQL Server migrations through SessionProfileVersion, including SQL-only hosts. For SCIM writes include the resource or PatchOp schema in `ScimRequest.Body`. The native service reports validation failures through `AuthResult.ErrorCode`. [Preview 13 modules](modules.md) explains the four additional plugins and their host contracts.

## Registration

```csharp
using Auth.Abstractions;
using Auth.AspNetCore;
using Auth.Security;
using Auth.TwoFactor;

builder.Services.AddAuth(connectionString, "example.test");
builder.Services.AddAuthSecurity();
builder.Services.AddCredentialEmails<ApplicationEmailSender>();
builder.Services.AddTwoFactor();
builder.Services.AddAuthentication("Auth").AddAuthSession();
builder.Services.AddAuthorization();
```

Implement ICredentialEmailSender in your ApplicationEmailSender. Import Auth.Core.Credentials for both ICredentialEmailSender and CredentialEmail. Register AddSocialLogin or AddGenericOAuth for tenant sign-in providers and AddAuthJwt for token exchange. A console host also needs logging. The sample console consumer resolves the packages without mapping any routes.

For web apps, call UseAuthentication and UseAuthorization. MapAuth and MapAuthPlatform optionally expose the built-in tenant and platform routes. You can instead inject the same interfaces into your controllers or application services. An HTTPS request supplies the caller, session and tenant host. Management operations require the reserved admin host and a live platform session. Keep host filtering, trusted proxy configuration and antiforgery protections in place. Treat services that change state as POST operations in custom controllers.

## Inject the services

```csharp
public sealed class Onboarding(IInvitationService invitations, ITenantPolicyService policies)
{
    public Task<AuthResult<InvitationDetails>> InviteSupplierAsync(
        string slug, string email, CancellationToken ct) =>
        invitations.InviteUserAsync(slug, new(email, IsExternal: true, ExternalType: "supplier"), ct);

    public Task<AuthResult<TenantSettings>> ConfigureAsync(string slug, CancellationToken ct) =>
        policies.UpdatePoliciesAsync(slug, new PolicyUpdate(
            PasswordPolicy: new(PasswordLifetimeSeconds: 7776000, FailureLimit: 5,
                FailureWindowMinutes: 10, LockDurationMinutes: 15),
            RateLimits: new(RequestLimit: 300, SensitiveRequestLimit: 30,
                DeliveryLimit: 3, RequestWindowSeconds: 60),
            Sessions: new(LifetimeMinutes: 480, MaximumLifetimeMinutes: 1440, AccessTokenMinutes: 15),
            Factors: new(TrustedDeviceMinutes: 0, AllowRecoveryCodes: true),
            Screening: new(CheckPwnedPasswords: false)), ct);
}
```

Read IsSuccess, StatusCode, Value, ErrorCode and RetryAfterSeconds. Success can mean a challenge was issued. Check TwoFactorRequired, VerificationRequired and SocialVerificationRequired before proceeding. GetSessionAsync returns a null value when signed out. Avoid logging request bodies, tokens, one-time codes, enrollment secrets and structured authentication results.

| Contract | Purpose |
| --- | --- |
| IAuthService, ICredentialManagement | Registration, sign-in, sign-out, verification and credential changes |
| IMultiSessionService | Optional AddAuthMultiSession registration. ListDeviceSessionsAsync returns held accounts. Pass a DeviceSessionRequest with the public session ID to SetActiveSessionAsync or RevokeDeviceSessionAsync. SignOutAsync ends all held sessions in this client. |
| ISessionService, IApplicationTokenService | Current session, devices, revocation, renewal and application JWT exchange |
| IProviderTokenService | Linked accounts and delegated provider API access |
| ITwoFactorService | Enrollment, challenges, OTP delivery, device trust, provisioning and recovery code replacement |
| ITwoFactorServerService | Server TOTP generation and confirmed owner access to unused recovery codes |
| ISocialLoginService | Enabled providers, authorization URL, callback and mailbox confirmation |
| IAuditService | Platform-only event search and login history |
| ILinkedAccounts | List and remove social connections with password confirmation |
| IPlatformAuthService | Separate platform sign-in and sign-out |
| ITenantService, ITenantPolicyService | Tenant directory, lifecycle, settings and policy groups |
| IUserService, IInvitationService | User administration, session revocation, invitations and acceptance |

## Outside a web request

Create a separate DI scope per trusted client. Provide the real client address from a trusted source. Bind the scope once with UsePlatform or UseTenant. Login establishes a normal session. The scope retains expiring session, device and social login credentials in memory and each operation rechecks the binding and session in a fresh data scope. Native calls create no HTTP context and perform no HTTP loopback. Use sequential calls and dispose the client after sign-out. Disposal alone does not revoke a database session.

```csharp
await using var scope = provider.CreateAsyncScope();
var client = scope.ServiceProvider;
client.GetRequiredService<IAuthContext>().UsePlatform(clientAddress);
var admin = client.GetRequiredService<IPlatformAuthService>();
var login = await admin.SignInAsync(new(email, password), ct);
if (!login.IsSuccess) throw new UnauthorizedAccessException();
try
{
    var policies = client.GetRequiredService<ITenantPolicyService>();
    var result = await policies.UpdatePoliciesAsync("northwind",
        new PolicyUpdate(Factors: new(TrustedDeviceMinutes: 0, AllowRecoveryCodes: false)), ct);
    if (!result.IsSuccess) throw new InvalidOperationException($"Policy update failed ({result.StatusCode})");
}
finally
{
    await admin.SignOutAsync(CancellationToken.None);
}
```

For a tenant client use UseTenant("northwind", clientAddress), then IAuthService.SignInAsync. Preserve that same client through MFA or OAuth completion. The provider still needs a browser redirect and a configured callback. The library prevents a web caller from changing its binding. Jobs have no implicit administrative privileges.

## Execution and transactions

Inject the public interfaces directly into backend services. Built-in routes use those same operations. Handlers return typed AuthResult values. Only the web adapter reads request headers and emits cookies or HTTP responses. Web calls combine caller cancellation with request cancellation. A completed database commit cannot be undone by cancelling the caller.

Session, device and sign-out cookie changes are queued per operation. The runner publishes them to the browser or native caller after the handler returns success. A failed commit discards the queue. An MFA retry after a rolled-back transaction can use the original unexpired proof. If the connection fails during commit the outcome can be unknown. Start a fresh challenge in that case. Audit writes are independent and failures are logged separately.

Each operation creates a fresh DI scope and AuthDb. This keeps tenant binding, session checks and policy reads independent across calls. A local transaction on your application's DbContext does not cover these operations. Do not assume a business write and an invitation are atomic. For workflows spanning both, persist an application work item with the business write and handle retries and duplicate delivery explicitly. No shared transaction API is provided.

Auth.Security reads policy from ISecurityStore and reserves attempts through ISecurityCounterStore. SQL Server supplies both by default. To share limits and lockouts in Redis, reference Auth.Redis and call AddAuthRedis with a connection string and an application-specific key prefix. Configure all replicas together. Existing counters are not transferred.

The overload taking `AuthRedisOptions` supports independent `CacheTenants`, `CacheSessions`, `CacheApiKeys`, `CachePermissions` and `CacheTemporaryState` options. All default to false. API key verification always checks the locked SQL row. Permission caching requires an `IVersionedPermissionProvider` whose revision changes with every grant change. One-time state still requires a successful SQL delete. Set `UseCounters = false` for SQL counters with Redis read caches. SQL checks active tenants, settings versions and live session eligibility on every new request. Share Data Protection keys across replicas and use a unique Redis prefix per environment.

An authorized ASP.NET Core GET can call `await http.GetRequestSessionAsync()` to display the session already validated by AddAuthSession. This keeps request limits, auditing and sliding renewal while avoiding a second tenant and session lookup. The snapshot excludes impersonation. Use ISessionService.GetSessionAsync for fresh verification after any change.

## Portable plugins

Auth.TwoFactor and Auth.Social each reference Auth.Core and Auth.Abstractions. Each can run on the .NET 10 runtime without the web host or SQL Server. Use AddTwoFactor and AddSocialLogin independently. The bundled AddAuth registration supplies the adapters. MapAuth maps routes only for registered services. A provider that requires MFA cannot issue a session if MFA is unavailable.

**Upgrading from preview 10** requires changing the namespace of ICredentialEmailSender and CredentialEmail to Auth.Core.Credentials. Keep the existing Data Protection key ring and application name. Protection purposes, database schema, route paths and application service signatures are unchanged.

### Implementing a different host

The contracts live in Auth.Abstractions.Plugins. Treat their implementations as trusted application infrastructure. Never expose a runner, store, credential generation or challenge snapshot to remote callers.

| Contract | Implementation responsibility |
| --- | --- |
| IPluginRunner | Open an isolated operation scope, validate origin and tenant, apply rate limits, resolve the requested handler, propagate cancellation and record the outcome. Publish state only after successful completion. |
| IPluginTenant | Resolve settings for the validated tenant. Enforce provider enablement and tenant overrides. |
| IPluginClient and IPluginState | Resolve a live session, confirm ownership, recheck revocation and stage client writes. StartAsync must enforce ITwoFactorGate before creating a session. CompleteAsync must join the proof transaction. |
| IPluginProtection | Provide authenticated encryption with durable keys. Preserve ordered purpose segments including tenant and owner. Reject unauthenticated values. |
| IPluginTransactions and IFactorStore | Share one operation scope with session issuance. Serialize sends and verification per challenge, detect concurrent replacement and first insert conflicts, and rotate the credential version on enrollment changes. Roll back on disposal without commit. |
| ISocialFlowStore | Atomically consume each unexpired callback or confirmation once, including under concurrent requests. |
| ISocialRegistration and ISocialStore | Stage invitation acceptance, user, provider link and session or challenge together. Serialize grant rotation per link and credential changes per owner. Recheck provider availability after remote exchange. |

Use a single scoped store instance throughout an operation. Register a TimeProvider, logging, the protection adapter and any credential email transport needed for enabled flows. The bundled implementation still uses SQL Server. Another database needs its own tested adapters. The standalone tests exercise selected operations and do not certify another persistence provider.

## Tenant settings

Read ITenantService.GetTenantAsync(slug). UpdateSettingsAsync replaces the sign-in flags. UpdatePoliciesAsync changes only supplied groups and leaves the rest of the workspace untouched. Each supplied group replaces that group's overrides. For a single-field change preserve the other fields using a record copy such as `current.Factors with { AllowRecoveryCodes = false }`. The HTTP equivalents are GET /api/platform/tenants/{slug}, POST /api/platform/tenants/{slug}/settings and POST /api/platform/tenants/{slug}/policies.

| Group | Valid values |
| --- | --- |
| PasswordPolicy | Optional expiry of 1–315360000 seconds, 1–100 attempts, window and lock of 1–43200 minutes |
| RateLimits | 1–1000000 per budget, window of 1–2592000 seconds |
| Sessions | All three values in minutes, 1–525600 for session and maximum, 1–1440 for access token. Access ≤ session ≤ maximum |
| Factors | 0–525600 minutes of device trust, optional recovery code flag |
| Screening | Optional Pwned Passwords range lookup. Local blocklist checks remain in place |

The database stores tenant overrides. Send an empty RateLimits, Sessions, Factors or Screening object to restore inherited defaults for that group. Null expiry disables rotation and zero trusted-device minutes disables trust. Enrolled users can replace recovery codes after owner confirmation. Disabling recovery blocks their use. Re-enabling it can restore unused codes. Shortened maximum session age applies to subsequent session checks. Session and JWT issuance lifetimes apply when issuing or renewing credentials. Issued tokens keep their original expiration subject to session validity. Existing counter deadlines remain in place. Platform administration has separate request budgets so a tenant limit cannot block the administrator from correcting it.

Online screening is opt-in. Only a five-character hash prefix is sent to the range provider. An outage blocks new passwords when enabled. Keep OAuth credentials, signing keys, email providers and other infrastructure in host configuration.

## Audit history

After platform authentication, call IAuditService.SearchAsync(new AuditQuery(Tenant: "northwind", Days: 7), ct). Omitting Tenant searches all tenants. Set SessionsOnly to true to select session issuance. Pass the returned Next cursor as Before for older events. Apply migrations through LinkedAccountIds. Session and account identifiers and peer addresses are sensitive. Configure access and retention separately. Ordinary audit writes follow operation completion and may be lost on failure. Monitor critical audit errors.

## Application and provider tokens

Run migrations through LinkedAccountIds before upgrading. ProviderCredentials adds nullable protected grants on SocialAccounts and pending SocialRequests. LinkedAccountIds assigns local IDs to new and existing connections. Existing accounts have no historical link date or recoverable provider credentials. Sign in with the provider again to obtain consent and credentials.

All routes below are relative to /api/auth on the tenant host.

| Purpose | C# service | HTTP |
|---|---|---|
| Issue a tenant assertion | IJwtService.GetTokenAsync | GET /token |
| Discover tenant public keys | IJwtService.GetJwksAsync | GET /jwks by default |
| Sign or verify an assertion | IJwtServerService.SignJwtAsync and VerifyJwtAsync | Trusted server code only |
| Exchange a local session for an application JWT and rotating proof | IApplicationTokenService.ExchangeAsync | POST /application-tokens/exchange |
| Rotate that pair | IApplicationTokenService.RefreshAsync | POST /application-tokens/refresh with `{"refreshToken":"<local proof>"}` |
| List the current user's linked provider accounts | ILinkedAccounts.ListAsync | GET /social/accounts |
| Fetch provider API access, refreshing near expiry | IProviderTokenService.GetAccessTokenAsync | POST /social/tokens/access |
| Force a provider exchange | IProviderTokenService.RefreshAsync | POST /social/tokens/refresh |

Enable assertion services with `AddAuthJwt(new JwtOptions { Issuer = "https://{tenant}.example.test", Audiences = ["api"] })`. The built-in store requires the JwtSigningKeys migration and shared Data Protection keys. Verification of issued assertions does not recheck the originating session.

Application token operations emit application-token.exchange and application-token.refresh audit events. Explicit cookie renewal uses ISessionService.RefreshSessionAsync and /refresh-session.

Apply the **SlidingSessions** migration before upgrading the host. It adds nullable workspace defaults and preserves each outstanding refresh credential's expiry. Set `SlidingExpiration = true` to renew a live tenant session on eligible successful authenticated requests. The interval must be positive and shorter than `Lifetime`. When omitted it defaults to one day or half the lifetime, whichever is shorter. A workspace can override the three lifetimes, sliding switch and interval in minutes. An inherited interval too long for the workspace uses the shorter default.

For a four-hour session with a one-hour interval, a request 45 minutes after login leaves the expiry alone. A request two hours after login moves the deadline to hour six. No renewal crosses the absolute cap. No requests means no automatic extension. Background requests can count, so this is not an idle timeout.

Forward all `Set-Cookie` values. Browser-only cookies remain browser-only. Signed session bearer clients must adopt `set-auth-token` when present. Application JWTs cannot renew a cookie. Explicit refresh remains available with sliding disabled.

### Refresh application JWTs on demand

Use one `Auth.Jwt.ApplicationTokenClient` per authenticated tenant and session ID. Keep it in trusted server memory across requests. Pass the current scoped `IApplicationTokenService` to each call. The first read exchanges the session, subsequent reads refresh inside the lead time, and concurrent callers share the replacement. A 401 from the resource triggers at most one refresh and retry. A failed refresh or expired refresh credential requires sign-in again. A 403 is returned directly.

```csharp
// Create once for this tenant session. The cookie policy controls session renewal.
var client = new ApplicationTokenClient(TimeProvider.System, TimeSpan.FromSeconds(30), renewSession: false);

// Use a trusted, fixed HTTPS destination with redirects and automatic cookies disabled.
using var response = await client.GetAsync(tokens, async (access, ct) =>
{
    using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.test/reports");
    request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", access);
    return await transport.SendAsync(request, ct);
}, cancellation);
```

Only supply replay-safe GET callbacks. Keep credentials out of logs, browser storage and redirects. This client has no timer. It refreshes before a read, even if the access token has already expired. The default `renewSession: true` allows a rotating refresh credential to extend a live session up to the absolute cap. For a cookie-backed caller use `false` so renewal follows the browser policy. Extending a session never extends an already issued refresh credential. Coordinate rotation and protected storage across replicas if requests for one session can reach multiple processes.

Configure `SocialPolicy.GenericOAuth` with trusted provider IDs, server credentials and HTTPS endpoints. Apply GenericOAuth after JwtSigningKeys. Use ISocialLoginService.StartAsync and CompleteAsync in the same client scope. Use GetLogoutUrlAsync before local sign-out to obtain a linked provider's end-session URL.

Provider operations require AddSocialLogin or AddGenericOAuth, a live tenant session and an enabled connection. The two token POST routes take `{"accountId":"<local GUID>"}` or `{"providerId":"google"}` or another configured provider ID. When both selectors are supplied they must match the same account. A local bearer alone cannot obtain provider access. The demo proxy keeps these token routes off the browser allowlist. Prefer using the service directly in the application backend.

```csharp
var providers = services.GetRequiredService<IProviderTokenService>();
var account = new ProviderTokenRequest(ProviderId: "google");
var access = await providers.GetAccessTokenAsync(account, ct);
if (access.IsSuccess && access.Value is { } token)
{
    // Use token.AccessToken only with the intended provider API.
}
// Explicit refresh is available when required.
var refreshed = await providers.RefreshAsync(account, ct);
```

Google requests openid, profile and email. Set RequestOfflineAccess on its ProviderCredentials to request offline access. Microsoft also requests User.Read and offline_access. Additional scopes are configured by the host using ProviderCredentials.Scopes. Review consent with the tenant before enabling new scopes. Issuance of a refresh token depends on the provider and prior consent.

```csharp
var google = new ProviderCredentials(clientId, clientSecret)
{
    RequestOfflineAccess = true,
    Scopes = ["https://www.googleapis.com/auth/calendar.readonly"]
};
```

Provider refresh credentials stay on the server. The response includes providerId, accessToken, accessTokenExpiresAt and scopes. Treat all returned access tokens as secrets. Scope metadata falls back to the requested or previous scopes when the provider omits scope. The application JWT refresh proof is stored as a hash. OAuth grants must be recoverable and are encrypted with tenant, provider configuration, subject and owner binding. Persist and protect a shared Data Protection key ring across replicas. Loss of keys or a configuration mismatch requires fresh authorization.

Access requests within five seconds of expiry refresh automatically. The account row is locked during the provider call, bounded by the configured backchannel timeout. If refresh includes an ID token, its signature, audience, issuer, subject and applicable directory must validate before storage. A rotated refresh credential replaces the old one. An omitted replacement preserves the previous credential. A 409 PROVIDER_REAUTH_REQUIRED indicates missing or unreadable credentials, expired refresh permission or a rejected refresh. Retry authorization with the provider. Upstream consent may need renewal. Unlinking deletes the local grant. Sign-out ends session access and leaves the link in place. Neither operation calls a provider revocation endpoint.

## Self-service accounts

Apply migration `20261213120000_ProfileImage` before starting the host. It adds nullable `auth.Users.Image`. Preview 7 removes the names-only list and moves the detailed list to `ILinkedAccounts`. Pass the returned local account ID to unlink. There are no compatibility aliases.

| Native method | Tenant route under /api/auth | Input |
|---|---|---|
| IAccountService.UpdateProfileAsync | POST /update-user | `{"name":"Lee","image":"https://example.org/lee.png"}` |
| IAccountService.RequestDeletionAsync | POST /delete-user | `{"currentPassword":"…"}` or `{}` for social-only sign-in |
| IAccountService.ConfirmDeletionAsync | POST /delete-user/confirm | `{"token":"…"}` |
| ILinkedAccounts.ListAsync | GET /social/accounts | Returns accountId, providerId, linkedAt and scopes |
| ILinkedAccounts.GetInfoAsync | POST /social/account-info | `{"accountId":"…"}` or providerId |
| ILinkedAccounts.UnlinkAsync | POST /social/unlink | `{"accountId":"…","currentPassword":"…"}` |

Profile updates only touch supplied fields. An explicit null image removes it. The host controls rendering. The library stores an HTTPS URL and never downloads it. UserInfo uses the existing provider access and refresh path, calls the fixed provider endpoint and verifies the subject. It returns selected profile fields without modifying the local account.

Link, unlink and deletion requests require a verified mailbox and password confirmation when enabled for the account. Otherwise use a social session under ten minutes old. When linking, a non-authoritative provider email requires an additional mailbox code from the original browser. Unlinking requires another enabled method and signs out every session.

Self-deletion defaults off. Register credential email delivery and configure the tenant predicate in the host. The following example enables it for every tenant.

```csharp
services.Configure<AccountOptions>(options => options.AllowDeletion = (_, _) => true);
```

Use the emailed code in a signed-in owner session. The code uses the tenant password-reset lifetime. Resending replaces it. Credential rotation invalidates it. The SQL transaction consumes the proof and deletes the user with cascading sessions, credentials, two-factor state and social grants. The host owns business data and audit retention. Deleting a link or user does not revoke upstream consent.

## Two-factor management

Apply the FactorManagement migration first. It cancels pending challenges. Use a tenant cookie session for management. Pass `new FactorConfirmation(currentPassword)` for both provisioning and code replacement. With AllowPasswordless enabled, verified social-only users can omit the password during the first ten minutes of a social session. Accounts with a password must confirm it.

| ITwoFactorService | POST under /api/auth/two-factor | Result |
| --- | --- | --- |
| GetTotpUriAsync | get-totp-uri with currentPassword | totpUri and qrCode for the existing secret |
| GenerateBackupCodesAsync | generate-backup-codes with currentPassword | recoveryCodes replacing every previous code |
| BeginVerificationAsync | challenge without a body | A challenge for the current session |
| VerifyAsync | verify-totp, verify-otp or verify-backup-code with challenge and code | Completes the selected proof. Re-verification keeps the same session |

Use GET methods to check hasAuthenticator, canGenerateBackupCodes and allowPasswordless. The route selects the proof type. Direct callers supply Method as totp, otp or recovery. A backup sign-in proof with disableSession set to true consumes the code without issuing a session. Do not request device trust with that option. Keep sensitive actions on the server and check the result there.

Resolve ITwoFactorServerService only in trusted code. GenerateTotpAsync accepts a TotpSecret containing a Base32 key. ViewBackupCodesAsync takes FactorConfirmation for the current owner. Hash-only sets created before migration remain usable but cannot be displayed. Replace them on REGENERATE_BACKUP_CODES. Keep the Data Protection key ring durable and shared between replicas. Exclude secrets, QR images, provisioning URIs and codes from logs and caches.

## Usernames

After registering AddUsername and binding the client, use the scoped IUsernameService for availability and password authentication. IAuthService.SignUpAsync accepts optional Username and DisplayUsername. IAccountService.UpdateProfileAsync and IUserService administrative operations accept the same fields.

```csharp
var names = services.GetRequiredService<IUsernameService>();
var availability = await names.IsUsernameAvailableAsync(new("alex.morgan"), cancellation);
var login = await names.SignInAsync(new("alex.morgan", password), cancellation);
if (login.Value?.TwoFactorRequired == true)
{
    // Complete the challenge with ITwoFactorService before accessing protected data.
}
```

Apply Usernames and TransientSessionCookies first. Custom ISocialRegistration adapters now implement RegisterAsync with a cancellation token and return AuthResult of PluginUser, so validation failures can stop provisioning before a provider link is created.

## Native session bearer clients

Register AddAuthBearer and bind IAuthContext.UseTenant in a fresh non-web scope. A successful sign-in or renewal publishes the signed credential on the scoped SessionBearerClient.Token property. Treat the value as secret. In a separate scope bound to the same tenant, present it before invoking the session service.

```csharp
var transport = services.GetRequiredService<SessionBearerClient>();
transport.UseToken(credential);
var sessions = services.GetRequiredService<ISessionService>();
var current = await sessions.GetSessionAsync(cancellation);
```

Never reuse a scope across clients. Web operations read the HTTP Authorization header and publish set-auth-token through the response. Native transport state cannot override a web caller.
