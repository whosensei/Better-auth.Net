# Auth .NET preview

Use the [plain Markdown plugin index](docs/agents/README.md) to select a module and read its registration steps and verification checks.

Use [Guest Access](docs/modules.md#guest-access) to opt selected lookups and form submissions into temporary visitor access.

For [phone authentication](docs/modules.md#phone-authentication), register `AddPhoneNumber` from Auth.Passwordless with an SMS sender. Use `IPhoneNumberService` for OTP verification, phone and password sign-in, recovery and number changes.

Configure [SCIM group permissions](docs/modules.md#scim-group-permissions) to map trusted groups to service actions and reconcile host grants in the same SQL transaction. See [managed SCIM connections](docs/modules.md#managed-scim-connections) for the SQL upgrade, administrator policy, scoped grants, credential rotation and retirement.

See [enterprise onboarding](docs/modules.md#enterprise-onboarding) for IEnterpriseService sign-in selection and callbacks, OIDC discovery, SAML metadata, IProviderManagement updates and transactional provisioning.

Embed tenant-scoped authentication in a .NET 10 application backed by SQL Server. The host selects the plugins, exposes routes and enforces access to its business data.

- [Integrate an existing application](INTEGRATION.md) walks through browser login, Minimal APIs, MVC and verification. For coding agents use the [documentation index](llms.txt) or [complete offline guide](llms-full.txt).
- [Install in another ASP.NET Core host](docs/host-integration.md) covers source and NuGet references, setup and a sign-in test.
- [Agent and contributor guide](AGENTS.md) covers implemented modules, architecture, coding rules and verification.

[Read the integration guides](mintlify/index.mdx) · [HTTP routes](mintlify/routes.mdx) · [Settings and defaults](mintlify/settings.mdx)

For the searchable site, run `npx mint dev` from `better-auth-dotnet/mintlify` using Node.js 22. Run `npx mint validate` and `npx mint broken-links` there after editing.

Apply migrations through **SessionProfileVersion** even on SQL-only hosts. SCIM clients must now [declare write schemas](docs/modules.md#required-write-schemas) for POST, PUT and PATCH. See [passwordless, API keys, federation and SCIM](docs/modules.md) for registration, [tenant provider mapping](docs/modules.md#tenant-provider-mapping), trust configuration and current limits. See [authentication history and linked accounts](docs/audit.md) for the administrator dashboard API, captured events and deployment considerations.

See [host provisioning hooks](docs/provisioning.md) for resolving enterprise identities, validating HR data before account creation and writing application records in the same transaction.

See [using the public C# services](docs/using-services.md) for injection, in-process authentication, optional HTTP routes and tenant policy updates. The [console consumer](samples/Auth.Consumer/Program.cs) uses only local NuGet packages. Build the packages first.

```sh
dotnet pack -c Release -o artifacts/packages
dotnet run --project samples/Auth.Consumer -c Release
```

From this directory with .NET 10 and Docker running, execute the tests against a disposable SQL Server database.

```sh
sh tests/keycloak.sh --release
```

The sample reads ConnectionStrings__Auth and Auth__Domain (for example example.test). Use a dedicated development database. Apply the migration using dotnet-ef 10 with both settings present.

```sh
dotnet ef database update --project src/Auth.SqlServer --startup-project samples/Auth.Server
```

## Security

Optional [Auth.Redis](docs/security.md#optional-redis-counters) shares rate limits and password lockouts across hosts. Its [read caches](docs/security.md#optional-redis-read-caches) keep SQL checks for revocation and policy changes. SQL Server remains the default. Optional API key, permission and callback caches retain live authorization and single-use checks. See [activity writes and Redis metrics](docs/security.md#activity-writes-and-redis-metrics).

See [tenant security](docs/security.md) for the optional Auth.Security plugin, SQL migration, rate limits, lockouts and password screening.

## Platform setup

See [tenant administration and invitations](docs/tenant-administration.md) for the registration modes, management routes, invitation delivery and policy overrides. See [user administration](docs/tenant-administration.md#user-administration) for the directory, timed suspension, session controls, password replacement, deletion and delegated access.

After applying migrations, supply `Bootstrap__Email` and `Bootstrap__Password` through the process environment for a single offline invocation. Use a password of 15 to 128 characters. This creates a new platform identity. Reusing an existing address fails without resetting its password.

```sh
dotnet run --project samples/Auth.Server -- bootstrap-admin
```

Remove the bootstrap variables before running the server. Configure local DNS and HTTPS for admin.example.test and one.example.test.

```sh
dotnet run --project samples/Auth.Server -- --urls https://localhost:7043
```

Use https://admin.example.test:7043/api/platform for the following requests. Preserve the host-only platform cookie between calls. Platform sessions expire after one hour.

| POST route | JSON input and behavior |
|---|---|
| /sign-in/email | Supply `email` and `password` for the platform identity |
| /tenants | `{"slug":"one"}` creates an active password tenant in admin-only mode. Set `registrationMode` to `public`, `invitation-only` or `admin-only`. Legacy `allowRegistration` remains supported. The creator and timestamp are recorded |
| /tenants/one/users | Supply `name`, `email` and `password` to provision an org user. Include `"isExternal":true` and `"externalType":"supplier"` or `"externalType":"invited"` for external accounts. The response excludes credentials and creates no user session |
| /sign-out | Revoke the platform session |

Sign in as the new user on https://one.example.test:7043/api/auth/sign-in/email. The integration tests use an in-process HTTPS client without local DNS setup.

| Route under /api/auth | Behavior |
|---|---|
| POST /sign-up/email | JSON name, email, password. Creates an org user and session atomically when registration and passwords are enabled |
| POST /is-username-available | Optional username plugin. Check availability for a candidate username |
| POST /sign-in/username | Optional username plugin. Supply username and password, optionally rememberMe and a local callbackURL |
| POST /sign-in/email | JSON email and password. Returns a public user and sets a secure host-only cookie |
| GET /get-session | Public user and session metadata or JSON null |
| POST /sign-out | Revokes the presented session in the current tenant and expires the cookie |

Current differences from upstream include required nonblank names, HTTP 409 for duplicate registration, cookie-first sign-in with an optional JWT exchange. Password hashes currently live on users. This is a development slice.

## Using the library in another ASP.NET Core project

Follow the [complete host walkthrough](docs/host-integration.md) to register the session scheme, apply migrations, provision a tenant and verify a protected route. The handler supplies name, email, user identifier and tenant_id claims. Platform operations require separate registration through MapAuthPlatform.

## Permissions plugin

Reference [Auth.Permissions](src/Auth.Permissions/Auth.Permissions.csproj) in the consuming application. The plugin depends on Auth.Core and the ASP.NET Core shared framework. The host owns service names, group membership and resource lookups.

```csharp
using Auth.Permissions;
using Auth.Permissions.Groups;

builder.Services.AddPermissions();
builder.Services.Configure<GroupPermissionOptions>(builder.Configuration.GetSection("Permissions"));

app.MapGet("/reports", GetReports)
    .RequirePermission("Reports", PermissionAction.View);
```

The standalone provider accepts reloadable configuration. Tenant and member keys are GUIDs. This example grants an org member view, create and edit.

```json
{
  "Permissions": {
    "Tenants": {
      "11111111-1111-1111-1111-111111111111": [
        {
          "Members": { "22222222-2222-2222-2222-222222222222": [] },
          "Services": { "Reports": [1, 2, 3] }
        }
      ]
    }
  }
}
```

For existing group data use `builder.Services.AddPermissions<ApplicationPermissionProvider>()` with an [IPermissionProvider](src/Auth.Permissions/IPermissionProvider.cs) implementation. Query by tenant and user on each request. Return one grant set per group so permissions cannot cross group ownership boundaries. IDs are 1 view, 2 create, 3 edit and 4 delete.

External access requires a resource resolver. Return a ResourceScope containing the actual tenant, subtype and owner ID. For supplier users, the matching group must include the supplier ID in its member array. For invited users, use the invitation scope ID. A missing scope denies external access. For record endpoints load ownership from trusted storage. For lists filter the database query by the same tenant and owner. See the [supplier collection](samples/Auth.Server/SupplierReports.cs).

Register more external subtypes with `builder.Services.Configure<ExternalUserOptions>(options => options.Types.Add("partner"))`. Public sign-up always creates an org user. Classification confers no grants on its own.

## Source layout

- Auth.Core contains tenant resolution and user classification independent of persistence and HTTP.
- Auth.Abstractions exposes application services and the [portable plugin contracts](docs/using-services.md#portable-plugins).
- Auth.TwoFactor and Auth.Social implement independent native services. Neither requires a shared web framework or database package.
- Auth.AspNetCore owns web routing, operation scopes, session handling and the Data Protection adapter.
- Auth.SqlServer owns tenant-bound persistence, transaction adapters, entity mappings and migration history.
- Auth.Permissions keeps policy registration, grant evaluation, and the standalone provider independent of the server. Architecture tests check its dependencies.

## Credential lifecycle

Run the CredentialLifecycle migration before deploying the updated library. Existing rows start with unverified email and matching credential versions. Enabling required verification also gates previously issued sessions. Users can request a verification code when signed out.

Import `Auth.Core.Credentials` for the delivery contracts. Register an implementation of [ICredentialEmailSender](src/Auth.Core/Credentials/ICredentialEmailSender.cs) after AddAuth and before building the host. The provider receives the tenant ID, slug, recipient, purpose, single-use token and expiration. Queue delivery to the supplied recipient. Select sender settings from the tenant identity. Treat the token as a secret.

```csharp
using Auth.AspNetCore;
using Auth.Core.Credentials;

builder.Services.AddCredentialEmails<ApplicationEmailSender>(options =>
{
    options.ForTenant = (tenantId, slug) => new CredentialPolicy(RequireVerifiedEmail: slug == "finance")
    {
        ResetLifetime = TimeSpan.FromMinutes(30),
        VerificationLifetime = TimeSpan.FromHours(1)
    };
});
```

All operations use POST under /api/auth on the tenant host. Email operations are opt-in. Password change works with AddAuth alone. The default verification policy is optional. With required verification, public registration returns verificationRequired and sends a code without starting a session. After confirmation the user signs in. Platform-provisioned users can request a code directly.

| Path | JSON fields | Effect |
|---|---|---|
| /send-verification-email | email | Send or replace a verification code |
| /verify-email | token | Verify the current address |
| /request-password-reset | email | Request recovery with the same public response for known and unknown addresses |
| /reset-password | token, newPassword | Set a new password |
| /change-password | currentPassword, newPassword | Authenticated password change |
| /change-email | currentPassword, newEmail | Authenticate the current session and send confirmation to the proposed address |
| /confirm-email-change | token | Set and verify the new address if it is still available |

Each code is bound to the tenant, user, credential version and purpose. SQL Server stores the hash. Reissue replaces the code for that purpose. Successful password changes, resets and confirmed address switches revoke all sessions and invalidate outstanding codes for that tenant user. A failed confirmation leaves the current address in place.

The POST confirmation contracts differ from upstream redirect flows. The sender is called inline. Delivery failure for public requests uses the same response as other requests and the user can retry. Host applications supply delivery infrastructure and throttling.

## Multiple accounts in one browser

Call `builder.Services.AddAuthMultiSession();` after AddAuth to enable account switching for tenant cookie sessions. The default is five accounts per client. Sign-out ends all held sessions. See [host setup and routes](docs/host-integration.md#multiple-accounts-in-one-browser).

## Device sessions and renewal

Apply the SessionManagement migration. Each tenant session gets a public ID. Sessions created before migration retain their expiration and have unknown device and start times. Sign in again to create a renewable session. Device labels are browser hints and may repeat. Activity timestamps update at most once a minute during normal reads.

Register tenant settings before building the host. The defaults are seven days of validity, a 30-day absolute lifetime from sign-in and 15-minute access tokens. Automatic renewal is off by default. This example enables it for finance.

```csharp
using Auth.AspNetCore;
using Auth.Core.Sessions;

builder.Services.Configure<TenantSessionOptions>(options =>
    options.ForTenant = (tenantId, slug) => slug == "finance"
        ? new SessionPolicy
        {
            Lifetime = TimeSpan.FromHours(4),
            SlidingExpiration = true,
            RenewalInterval = TimeSpan.FromHours(1),
            MaximumLifetime = TimeSpan.FromHours(12),
            AccessTokenLifetime = TimeSpan.FromMinutes(5)
        }
        : new SessionPolicy());
```

| Route under /api/auth | Behavior |
|---|---|
| GET /list-sessions | Current user's active tenant sessions with public IDs, timestamps, user agent and isCurrent |
| POST /refresh-session | Extend the current cookie session up to its absolute limit and return the updated cookie |
| POST /revoke-session | Pass `{"sessionId":"<public GUID>"}`. Revocation is idempotent and limited to the caller's sessions |
| POST /revoke-other-sessions | Keep only the current session |
| POST /revoke-sessions | Sign out of all sessions of this tenant user |

Apply the **SlidingSessions** migration before upgrading the host. It adds nullable workspace defaults and preserves each outstanding refresh credential's expiry. Set `SlidingExpiration = true` to renew a live tenant session on eligible successful authenticated requests. The interval must be positive and shorter than `Lifetime`. When omitted it defaults to one day or half the lifetime, whichever is shorter. A workspace can override the three lifetimes, sliding switch and interval in minutes. An inherited interval too long for the workspace uses the shorter default.

For a four-hour session with a one-hour interval, a request 45 minutes after login leaves the expiry alone. A request two hours after login moves the deadline to hour six. No renewal crosses the absolute cap. No requests means no automatic extension. Background requests can count, so this is not an idle timeout.

Forward all `Set-Cookie` values. Browser-only cookies remain browser-only. Signed session bearer clients must adopt `set-auth-token` when present. Application JWTs cannot renew a cookie. Explicit refresh remains available with sliding disabled.

## Session bearer authentication

Register `AddAuthBearer(signingKey)` to receive a signed session credential through `set-auth-token` and present it as an Authorization bearer on the same tenant. The [host guide](docs/host-integration.md#session-bearer-transport) covers signature enforcement, rotation, cookie conflicts and browser exposure. This optional transport uses existing SQL sessions.

## Optional JWT plugin

For tenant-scoped asymmetric signing, register `builder.Services.AddAuthJwt(new JwtOptions { Issuer = "https://{tenant}.example.test", Audiences = ["api"] });`. Apply the JwtSigningKeys migration and share Data Protection keys across replicas. See [public keys, signing and verification](docs/host-integration.md#publicly-verifiable-tenant-jwts).

### Session-backed access and refresh tokens

Reference [Auth.Jwt](src/Auth.Jwt/Auth.Jwt.csproj) and register the plugin before building the application. Use a dedicated base64-encoded random secret of at least 32 bytes provided by the host.

```csharp
using Auth.Jwt;

builder.Services.AddAuthJwt("https://auth.example.test", "studio-api",
    Convert.FromBase64String(builder.Configuration["Auth:SigningKey"]!));
```

1. Sign in with the existing tenant endpoints. POST /api/auth/application-tokens/exchange with the session cookie to receive accessToken, refreshToken, expiresAt and refreshExpiresAt. Issuing a new pair replaces the session's refresh credential.
2. Send the access token in the Authorization header using the Bearer scheme on the same tenant host. The handler validates the signed tenant, session and user binding against current SQL state on each request. An invalid compact application JWT never falls back to cookies.
3. POST /api/auth/application-tokens/refresh with `{"refreshToken":"<opaque token>"}` to exchange a live refresh token. Serialize refresh attempts and replace the stored pair on success. Only one concurrent exchange can succeed. The application must sign in again if it loses the replacement. The bearer alone cannot request new credentials.

The plugin uses HS256 and one signing key per registration. It validates issuer, audience, type and time. Refresh credentials are stored as hashes. Session revocation and credential changes invalidate both forms of access immediately. The separate asymmetric registration below can run alongside this exchange.

## Optional MFA plugin

Reference [Auth.TwoFactor](src/Auth.TwoFactor/Auth.TwoFactor.csproj) from the host, apply the TenantTwoFactor migration using the update command above and register the plugin after AddAuth. MapAuth includes its routes automatically. The plugin covers tenant password and social sign-in. Platform administrator authentication is separate.

```csharp
using Auth.TwoFactor;

builder.Services.AddTwoFactor(options =>
{
    options.Issuer = "Studio";
    options.ForTenant = (tenantId, slug) => new TwoFactorPolicy
    {
        Required = slug is "finance" or "mail",
        AllowTotp = slug != "mail",
        AllowEmail = slug is "studio" or "mail",
        AllowRecoveryCodes = slug != "finance",
        DeviceLifetime = slug == "studio" ? TimeSpan.FromDays(7) : TimeSpan.Zero
    };
});
```

Resolve policy from the validated tenant ID or slug. The defaults enable optional authenticator enrollment and recovery codes. Email OTP and device trust are opt-in. A required tenant must allow at least one primary method. Register AddCredentialEmails with a sender that handles CredentialPurpose.TwoFactor and VerifyEmail before enabling email. An email-only required tenant verifies the mailbox before starting enrollment.

| Tenant in the example | Sign-in options |
| --- | --- |
| finance | Required authenticator app without recovery codes or device trust |
| mail | Required email OTP for a verified address, plus recovery codes |
| studio | Optional enrollment. An enrolled authenticator and verified address allow either proof, plus recovery codes |

### Client flow

All routes below are relative to /api/auth on the tenant host. Send JSON for POST requests.

1. For optional setup, GET /two-factor/methods with an active session. Display the returned setup methods. POST `currentPassword` and `method` (totp or otp) to /two-factor/enable. Required enrollment can also begin during sign-in.
2. Check registration and sign-in for `verificationRequired` or `EMAIL_NOT_VERIFIED` before MFA. Complete email verification and sign in again. A `twoFactorRequired` response contains `operation`, `challenge`, `expiresAt`, `method`, `twoFactorMethods`, `canRecover` and `canTrustDevice`. A pending challenge grants no session or JWT.
3. Present only the methods in `twoFactorMethods`. A `totp` enrollment displays the PNG data URI in `qrCode` or manual `secret`. Never log or persist these in the browser. A later sign-in offers TOTP only after the user confirmed the authenticator. Email is available to verified accounts when permitted and configured.
4. When both methods are offered, selecting `otp` calls POST /two-factor/send-otp with `{"challenge":"..."}`. If the initial `method` is `email`, a code was already sent. Resending replaces the previous code after a 30-second cooldown. Switching methods preserves the original deadline, failed attempt count and challenge.
5. POST `challenge`, `code` and optional `trustDevice` to /two-factor/verify-totp or /two-factor/verify-otp. Use /two-factor/verify-backup-code when `canRecover` is true. Use `totpDigits` and `emailDigits` to size the inputs. Enrollment returns recovery codes when enabled. Completing enrollment by email discards any unconfirmed QR secret.
6. To remove optional MFA, POST `currentPassword` to /two-factor/disable and complete the challenge. Factor changes invalidate earlier sessions and device trust. A required tenant refuses removal.
7. POST /two-factor/forget-devices with a session to revoke remembered devices for the tenant account. Only an authenticator or email sign-in proof can establish trust. Normal sign-out retains trust. A trusted device still requires primary authentication.
8. See [two-factor management](docs/using-services.md#two-factor-management) for QR retrieval, replacement codes and re-verification.

See the [MFA standards review](../docs/mfa-standards.md) for assurance limits, policy changes and test evidence.

Only the newest challenge for a tenant account can complete. By default challenges expire after five minutes and five failed proofs across challenges lock verification for ten minutes. Authenticator codes use 30-second steps with one adjacent step allowed in either direction. After a successful proof, wait for a new code before signing in again.

Persist and protect the ASP.NET Core Data Protection key ring. Replicas of the same application must share keys and application name. Losing keys makes encrypted authenticator secrets unreadable. Keep old keys available through rotations. Use HTTPS and prevent caching of enrollment responses.

## Generic OAuth

Register `AddGenericOAuth` in Auth.Social or add `GenericOAuth` clients to an existing SocialPolicy. Apply the GenericOAuth migration before upgrading. See [configuration, provider presets and callback handling](docs/host-integration.md#generic-oauth).

## Google and Microsoft sign-in

Reference [Auth.Social](src/Auth.Social/Auth.Social.csproj) and Auth.TwoFactor. Apply the TenantSocialAccounts and SocialSessionBinding migrations with the command above. Register after AddAuth and before building the host. Use an application-owned tenant configuration store and load secrets on the server.

```csharp
using Auth.Social;
using Auth.TwoFactor;

builder.Services.AddTwoFactor();
builder.Services.AddCredentialEmails<ApplicationEmailSender>();
builder.Services.AddSocialLogin(options =>
{
    options.ForTenant = (tenantId, slug) => slug switch
    {
        "studio" => new SocialPolicy
        {
            Callback = new Uri("https://studio.example.test/auth/callback"),
            Google = new ProviderCredentials(googleClientId, googleSecret),
            Microsoft = new ProviderCredentials(entraClientId, entraSecret),
            MicrosoftDirectoryId = directoryId
        },
        _ => null
    };
});
```

Use the existing AddTwoFactor and AddCredentialEmails registrations if already configured. MapAuth adds the social routes. Omit a provider to disable it. Microsoft requires a specific Entra directory GUID. Register the exact frontend callback as a web redirect URI with each enabled provider. The browser must use the same tenant host for the start, callback and completion requests. A same-origin proxy must forward host-only cookies and Set-Cookie headers and enforce origin checks.

### Browser protocol

| Endpoint under /api/auth | Client action |
| --- | --- |
| GET /social/providers | Display the returned provider names for the current tenant. |
| POST /social/start | Send `{"provider":"google"}` or `{"provider":"microsoft"}`. Navigate to the returned `url`. |
| POST /social/complete | On the registered callback page, take `code` and `state` from the query string, clear the URL and POST both as JSON. Stop on provider cancellation. |
| POST /social/confirm-email | When `socialVerificationRequired` is true, send the emailed `token` from the same browser. |
| POST /two-factor/verify-totp, /two-factor/verify-otp or /two-factor/verify-backup-code | When `twoFactorRequired` is true, follow the MFA protocol above. Wait for completion before requesting a JWT. |

For linking, send `link: true` from a verified session with `currentPassword` when password sign-in is available for that user. Social-only users need a recent session. Keep the original session through completion and any email challenge. The email must match. Success returns `linked: true`. Each user can have one link per provider. See [self-service accounts](docs/using-services.md#self-service-accounts) for listing, provider profiles, unlinking, profile edits and confirmed account deletion.

### Policies and operations

- The authorization code flow uses S256 PKCE, a nonce and single-use SQL state bound to the tenant and browser. One pending flow per browser host is supported. Restart after five minutes. Redact callback query strings and request bodies from logs. Set a no-referrer policy on the callback page and rate-limit starts and email delivery in the host.
- The plugin validates signed OpenID Connect ID tokens and uses a hash of issuer and case-sensitive subject to identify a provider account within its tenant. Provider grants are encrypted with ASP.NET Core Data Protection. See [application and provider tokens](docs/using-services.md#application-and-provider-tokens) for consent, configuration and migration steps.
- Tenant registration policy applies to new identities. A new account needs a valid email claim. Microsoft and non-hosted Google addresses require a SocialRegistration email through ICredentialEmailSender. Verified Gmail or Google Workspace addresses can proceed directly. See [Google identity guidance](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token) and [Microsoft ID token claims](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference).
- SocialPolicy.RequireMfa defaults to true and fails closed without the MFA plugin. A provider MFA claim cannot complete a local challenge. The existing trusted-device policy applies. Setting RequireMfa to false still respects tenant-wide requirements and enrolled factors.
- A disabled provider blocks its pending challenges, sessions and JWTs while disabled. Restoring the same settings can restore access to unexpired sessions. Revoke sessions explicitly when permanent invalidation is required.

### Token selection

Use [application and provider tokens](docs/using-services.md#application-and-provider-tokens) to select the right service. Use /api/auth/application-tokens/refresh for local JWT rotation. Google and Microsoft use /api/auth/social/tokens/refresh. Apply both new migrations and configure durable Data Protection keys before rollout.

[Google reCAPTCHA setup](docs/host-integration.md#optional-google-recaptcha) covers optional v2 and v3 checks for tenant web operations through Auth.Security.

[Username sign-in](docs/host-integration.md#username-sign-in) adds tenant-scoped identifiers, separate display usernames, availability checks and optional immutable names. Apply `Usernames` then `TransientSessionCookies` and register `AddUsername()` after `AddAuth`.
