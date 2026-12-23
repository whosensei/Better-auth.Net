# Embed Auth in another ASP.NET Core host

Use [Guest Access](modules.md#guest-access) to opt selected lookups and form submissions into temporary visitor access.

For [phone authentication](modules.md#phone-authentication), register `AddPhoneNumber` from Auth.Passwordless with an SMS sender. Use `IPhoneNumberService` for OTP verification, phone and password sign-in, recovery and number changes.

Configure [SCIM group permissions](modules.md#scim-group-permissions) to map trusted groups to service actions and reconcile host grants in the same SQL transaction. See [managed SCIM connections](modules.md#managed-scim-connections) for the SQL upgrade, administrator policy, scoped grants, credential rotation and retirement.

See [enterprise onboarding](modules.md#enterprise-onboarding) for IEnterpriseService sign-in selection and callbacks, OIDC discovery, SAML metadata, IProviderManagement updates and transactional provisioning.

This walkthrough uses a .NET 10 web app, SQL Server, tenant cookie sessions and the optional Auth.Security plugin. The [sample server](../samples/Auth.Server/Program.cs) handles first-time administration. Your app serves tenant routes and a protected `GET /account`. Both use the same development database and parent domain.

For a backend that owns its own controllers or runs without HTTP routes, see [in-process services](using-services.md) and the [console consumer](../samples/Auth.Consumer/Program.cs).

For shared rate limits and password lockouts, see [optional Redis counters](security.md#optional-redis-counters). See [optional read caches](security.md#optional-redis-read-caches) for version-checked tenant settings and session profiles. All read caches are opt-in. [Activity write intervals](security.md#activity-writes-and-redis-metrics) work without Redis.

## 1. Reference the library

Choose one approach. Run the following from `better-auth-dotnet` with the .NET 10 SDK. Replace the example path with your web project.

**Developing against source** — use project references when the library checkout is available on every build machine.

```sh
host=/absolute/path/to/MyApi/MyApi.csproj
dotnet add "$host" reference src/Auth.AspNetCore/Auth.AspNetCore.csproj src/Auth.Security/Auth.Security.csproj
```

**Using NuGet packages** — build a local feed. The preview version is defined in [src/Directory.Build.props](../src/Directory.Build.props). Keep all Auth packages on the same build.

```sh
dotnet pack Auth.slnx -c Release -m:1 -o artifacts/packages
```

In the host directory add the absolute path to that packages folder as a source in the host's NuGet.Config. Keep your existing dependency sources. Map `Auth.*` to the local feed when using multiple sources. See the [isolated restore configuration](../tests/consumer.nuget.config) for a mapping example. Add these references inside the host project, then run `dotnet restore`. For central package management move versions to the host's Directory.Packages.props.

```xml
<ItemGroup>
  <PackageReference Include="Auth.AspNetCore" Version="0.1.0-preview.13" />
  <PackageReference Include="Auth.Security" Version="0.1.0-preview.13" />
</ItemGroup>
```

Auth.AspNetCore brings in the SQL adapter, Core and Abstractions. For an isolated check after rebuilding the same preview version, restore with `--packages` pointing to a fresh directory to avoid reusing cached Auth binaries.

## 2. Wire up Program.cs

This complete example assumes Auth is the default authentication scheme. In an existing app merge the registrations into its builder and reuse the existing middleware pipeline.

```csharp
using Auth.AspNetCore;
using Auth.Security;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuth(
    builder.Configuration.GetConnectionString("Auth")
        ?? throw new InvalidOperationException("Set ConnectionStrings__Auth."),
    builder.Configuration["Auth:Domain"]
        ?? throw new InvalidOperationException("Set Auth__Domain."));
builder.Services.AddAuthSecurity();
builder.Services.AddAuthentication("Auth").AddAuthSession();
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapAuth();
app.MapGet("/account", (HttpContext http) => Results.Ok(new
{
    name = http.User.Identity!.Name,
    tenantId = http.User.FindFirst("tenant_id")!.Value
})).RequireAuthorization();
app.Run();
```

If another scheme is already the default, use `builder.Services.AddAuthentication().AddAuthSession();` and explicitly select the registered scheme on tenant endpoints with `.RequireAuthorization(policy => policy.AddAuthenticationSchemes("Auth").RequireAuthenticatedUser())`. Check for an existing scheme named Auth first.

`MapAuth()` exposes tenant operations under `/api/auth`. Add `app.MapAuthPlatform();` before Run only if this app should also expose the administration API. The offline bootstrap command belongs to the sample. Mapping routes alone does not add that command to your application.

## 3. Prepare a dedicated development database

Install dotnet-ef 10. Configure local DNS for `admin.example.test` and `one.example.test` to resolve to loopback. Configure Kestrel with a trusted HTTPS certificate covering both names. The parent domain setting contains no scheme, subdomain or port.

Supply the connection string through a secret store or environment variable. Set these values for both the sample and your app. Run migration commands from the library checkout matching the host's package version.

```sh
export Auth__Domain=example.test
export ConnectionStrings__Auth="${AUTH_SQL_CONNECTION:?Set a development SQL connection string}"
dotnet ef database update --project src/Auth.SqlServer --startup-project samples/Auth.Server
```

AuthDb uses `auth.__EFMigrationsHistory`. Preview 13 includes migrations through SessionProfileVersion. Apply this migration on SQL-only hosts too. Back up before upgrading. DirectoryAttributes adds nullable JSON storage on each SCIM User row. Existing rows continue to expose the canonical mailbox until contact data is supplied. Downgrading drops the additional attributes. The earlier DirectoryLifecycle migration copies existing SCIM profiles and attributes provider sessions to the previously exclusive directory. Admin-created accounts keep host profile ownership. Resolve multiple sources and retained deletions before any downgrade to the single-directory schema. Review migration SQL before deploying to an existing database. Your business schema and migrations remain host-owned.

## 4. Provision one tenant

For a new database only, supply `Bootstrap__Email` and `Bootstrap__Password` privately to the sample for one offline run. Use a fresh platform address and a 15–128 character password. If you already have an administrator, skip bootstrap.

```sh
dotnet run --project samples/Auth.Server -- bootstrap-admin
unset Bootstrap__Email Bootstrap__Password
```

Start the sample from the library directory.

```sh
dotnet run --project samples/Auth.Server -- --urls https://localhost:7043
```

Use an HTTP client with a cookie jar. Send JSON POSTs to `https://admin.example.test:7043/api/platform` with these suffixes, in order. Substitute your own values for placeholders.

| Path | JSON body |
| --- | --- |
| /sign-in/email | `{"email":"<platform email>","password":"<platform password>"}` |
| /tenants | `{"slug":"one"}` |
| /tenants/one/users | `{"name":"Sam","email":"sam@example.test","password":"<new user password>"}` |
| /sign-out | `{}` |

The tenant defaults to admin-only registration. Creating the user does not sign them in. Stop the sample to free port 7043. Run your host with the same database settings and HTTPS certificate.

```sh
dotnet run --project /absolute/path/to/MyApi/MyApi.csproj --no-launch-profile -- --urls https://localhost:7043
```

## 5. Verify the host

Use `https://one.example.test:7043` for all of these requests. Start with an empty cookie jar and keep it through the sequence. Send JSON for POST requests.

| Request | Expected result |
| --- | --- |
| GET /api/auth/options | The response identifies slug one. |
| GET /account | 401 before login. |
| POST /api/auth/sign-in/email with Sam's email and password | A secure host-only session cookie for the default password flow. If you enabled MFA, finish the challenge first. |
| GET /api/auth/get-session | Sam's public profile and session metadata. |
| GET /account | 200 with Sam's name and tenant ID. |
| POST /api/auth/sign-out with `{}`, then GET /account | Session revoked and access returns 401 again. |

If options returns 404, check DNS, the actual Host header, parent domain and active tenant in the selected database. For a 403 check HTTPS and the Origin header, including the port. For a 401 after login check cookie storage, the hostname and the selected authentication scheme.

## Before extending the host

- Preserve the validated public host and HTTPS scheme through trusted proxies. Forward cookies and Set-Cookie separately. Keep browser requests same-origin. Protect custom state-changing endpoints against CSRF.
- Apply [current grants and resource checks](../README.md#permissions-plugin) to business data. The example checks sign-in only. Keep [administration](tenant-administration.md) and [audit access](audit.md) restricted.
- Review [security settings](security.md), configure durable shared Data Protection keys for replicas and provide a real [email sender](using-services.md) before enabling email flows. Keep test inboxes and credentials out of deployments.
- Register [optional modules](modules.md) before Build. Use [provisioning hooks](provisioning.md) for transactional host records. Test tenant separation, sign-out, failure paths and your actual providers before deployment.

## Optional Google reCAPTCHA

Reference Auth.Security and register independently of AddAuthSecurity. This example enables v3 for one tenant. Load the server key from secret configuration.

```csharp
var secret = builder.Configuration["Recaptcha:SecretKey"]
    ?? throw new InvalidOperationException("Missing reCAPTCHA secret");
builder.Services.AddGoogleRecaptcha(slug => slug == "studio" ? new GoogleRecaptchaOptions
{
    SecretKey = secret,
    AllowedHostnames = ["studio.example.com"],
    ExpectedAction = route => route switch
    {
        "/sign-in/email" => "sign_in",
        "/sign-in/username" => "sign_in_username",
        "/sign-up/email" => "sign_up",
        "/request-password-reset" => "password_reset",
        _ => throw new InvalidOperationException()
    }
} : null);
```

Send a fresh Google response in `x-captcha-response` for each submission. These four tenant paths are the defaults. Set `Endpoints` to replace them with exact operation paths relative to /api/auth. Match the browser action and hostname, even when a proxy changes the API host. For v3 configure `ExpectedAction` to require a score and the corresponding action. Scores below `MinScore` (default 0.5) fail. For v2 omit `ExpectedAction`. Set `SendRemoteIp` only if the connection address represents the client.

The check runs after tenant binding and rate limiting. Missing proof returns 400, rejected proof returns 403 and verification outages return 503. The Google request times out after ten seconds. Non-web IAuthContext clients are trusted and skip this browser challenge. Never relay untrusted requests through a detached native client. Platform operations are excluded. No database migration is required.

## Username sign-in

Apply the `Usernames` and `TransientSessionCookies` SQL migrations in order before deploying this library build, even when the routes are disabled. The first adds nullable account and MFA fields and a unique filtered index on tenant and canonical username. The second preserves browser-only cookies across renewal. Existing users retain email login and have no username until one is assigned. Existing sessions retain their prior persistence.

Register `builder.Services.AddUsername();` after `AddAuth` to enable the defaults. For tenant-specific behavior use this overload instead.

```csharp
builder.Services.AddUsername(slug => slug == "studio" ? new UsernameOptions
{
    ImmutableUsername = true,
    MinUsernameLength = 3,
    MaxUsernameLength = 30,
    SendVerificationOnSignIn = true,
    VerificationPage = new Uri("https://studio.example.com/confirm")
} : null);
```

| POST path below /api/auth | Body | Result |
|---|---|---|
| /sign-up/email | email, password, name, optional username and displayUsername | Standard registration result |
| /is-username-available | username | available boolean for the current tenant |
| /sign-in/username | username, password, optional rememberMe and callbackURL | Session or MFA challenge |
| /update-user | username and/or displayUsername, optionally name and image | Authenticated partial update |

Usernames default to 3–30 ASCII letters, digits, underscores or dots. The canonical key is lowercase. A new account keeps the submitted spelling as its display username unless explicitly supplied. A valid display-only signup can infer a username. Invalid login syntax in a display-only signup leaves the login name unset. Profile edits keep the fields independent. Omit unchanged fields. Empty usernames are invalid. Immutable usernames permit the first assignment and same-key edits. The display value is never a credential or permission grant.

Set `UsernameNormalization = null` for case-sensitive identifiers. Configure `UsernameValidator` and `DisplayUsernameValidator` with asynchronous delegates taking a value and cancellation token. Independent `ValidateUsernameAfterNormalization` and `ValidateDisplayUsernameAfterNormalization` switches default to false. `DisplayUsernameNormalization` defaults to identity. `IncludeDisplayUsername = false` skips display writes. SQL storage is limited to 256 UTF-16 code units per field. Canonical keys cannot end in spaces. Plan a data migration and collision review before changing normalization for existing accounts. `SocialUsername` maps verified social registration email and name to a candidate username. It never renames a returning user or links identities.

An availability response reserves nothing. Handle `USERNAME_IS_ALREADY_TAKEN` on writes and enable request limits. The browser receives an HttpOnly session cookie. Set `rememberMe` to false for a browser-session cookie. Server expiry and revocation policies still apply. Supply a local path such as `/account` as callbackURL. Successful completion returns redirect and url plus a Location header. Finish MFA before navigating. External URLs and protocol-relative paths are rejected.

When verified email is required, an unverified account receives `EMAIL_NOT_VERIFIED` only after the correct password. Enable `SendVerificationOnSignIn` and configure credential email delivery for automatic resends. An optional trusted HTTPS verification page receives token and URL-encoded callbackURL in its fragment. The page must POST the token to /verify-email and validate the local return path before navigation. Never log the fragment or treat it as an authenticated session.

The Google reCAPTCHA defaults cover username sign-in too. Add an action for /sign-in/username to any v3 action switch and include that route in custom endpoint lists. The ASP.NET principal exposes the canonical value as preferred_username. Continue using the stable user ID for authorization.

## Session bearer transport

Register this optional extension from Auth.AspNetCore after AddAuth. It uses the existing tenant sessions, routes and SQL store. No database migration or JWT registration is required. Store a dedicated random key of at least 32 bytes as Base64 in the host secret manager and use the same key on all replicas.

```csharp
var encoded = builder.Configuration["Bearer:SigningKey"]
    ?? throw new InvalidOperationException("Configure the session signing key.");
builder.Services.AddAuthBearer(Convert.FromBase64String(encoded), options =>
{
    options.RequireSignature = true;
    options.EnabledForTenant = slug => slug == "studio";
});
builder.Services.AddAuthentication("Auth").AddAuthSession();
```

1. Sign in on the validated HTTPS tenant host. Read `set-auth-token` only after a successful session write. A pending MFA challenge has no session credential. Complete the challenge first.
2. Send `Authorization: Bearer <credential>` on the same host, including GET /api/auth/get-session, GET /api/auth/list-sessions or a protected application endpoint. Both the encoded header and its URL-decoded form work. Do not send a second user's cookie.
3. POST /api/auth/refresh-session to renew a renewable session. Replace the stored credential with the returned header. With sliding enabled, also accept replacement headers on authenticated reads. POST /api/auth/sign-out revokes that session. Remove the credential locally on sign-out or loss of access.

The response header carries the same signed opaque credential as the host-only session cookie. A holder has the full session's authority, including renewal and any enabled application-token exchange. Keep the value in secure client storage. Redact Authorization, Cookie, Set-Cookie and set-auth-token in all telemetry. Enabling this transport exposes a credential to scripts that can read sign-in responses. Keep browser-facing proxies cookie-only unless this exposure is explicitly intended. The extension merges the exposed header list without authorizing additional origins. Existing HTTPS, origin, tenant, current policy, expiry and revocation checks remain in force.

| Option | Behavior |
|---|---|
| RequireSignature | Defaults to false for upstream compatibility. Raw session values are accepted in that mode. True rejects unsigned bearer and cookie values, including old raw cookies. Plan for reauthentication. |
| CookiePrefix | Defaults to better-auth. The cookie name is __Host-{prefix}.session_token. A prefix change requires clients to obtain the new cookie. |
| PreviousSigningKeys | Verification only. During rotation deploy both keys to all replicas before changing the issuing key. Renewals use the current key. Remove retired keys after rollover. To invalidate a session, revoke it in SQL. |
| EnabledForTenant | Defaults to all active tenants. Disabled tenants keep their existing cookie and JWT behavior. Platform, guest and SCIM directory credentials stay separate. |
| AllowCookieFallback | Defaults to true. A valid cookie wins against an invalid or revoked session bearer. Set false for clients that must reject an invalid session bearer even when a cookie is present. |

Two distinct live session credentials return HTTP 400 with CONFLICTING_SESSION_CREDENTIALS before operation hooks, even for the same account. A matching pair is accepted. A live bearer wins over a stale cookie. Compact JWTs stay on the application JWT path with no cookie fallback. A JWT cannot renew a tenant session or be exchanged for another application token pair. The optional bearer extension accepts opaque identifiers issued by this .NET store. It does not import sessions from a TypeScript database.

## Multiple accounts in one browser

After AddAuth, opt in before building the host. MapAuth exposes the following tenant endpoints. No additional migration is needed. Persist the ASP.NET Core Data Protection key ring and share it across replicas of the same app.

```csharp
builder.Services.AddAuthMultiSession(maximumSessions: 5);
```

Sign in to each account on the same tenant host. Complete any MFA challenge before switching. Each successful login saves a protected HttpOnly cookie. Signing in again to the same account revokes its previous held session. The limit includes the active account and accepts 1 through 10. At capacity a new account revokes the oldest held session.

| Method | Route | Behavior |
| --- | --- | --- |
| GET | `/api/auth/multi-session/list-device-sessions` | Returns an array of user and session pairs. Check session.isCurrent and use session.id for writes. |
| POST | `/api/auth/multi-session/set-active` | Send `{"sessionId":"<guid>"}` to activate a held session without extending its lifetime. |
| POST | `/api/auth/multi-session/revoke` | Send the same body to remove a held session. Removing the active account selects the first valid remaining slot or clears the login. |

Use cookie requests without an Authorization header. An ID alone grants no access. A valid device cookie can restore a login even if the active cookie is missing. Switching affects all tabs on that host. Reload account data after a switch. POST `/api/auth/sign-out` revokes all held sessions for that browser and tenant. The separate `/api/auth/revoke-sessions` operation still targets one account across devices.

## Publicly verifiable tenant JWTs

Reference Auth.Jwt and apply the `JwtSigningKeys` migration after `TransientSessionCookies` for the built-in SQL store. Persist the ASP.NET Core Data Protection key ring, protect it at rest and share it across replicas with the same application name. Register the plugin after AddAuth and before building the host. MapAuth supplies the routes.

```csharp
using Auth.Jwt;

builder.Services.AddAuthJwt(new JwtOptions
{
    Issuer = "https://{tenant}.example.test",
    Audiences = ["reports-api"],
    Algorithms = ["ES256"],
    Lifetime = TimeSpan.FromMinutes(10),
    RotationInterval = TimeSpan.FromDays(30),
    GracePeriod = TimeSpan.FromDays(1)
});
```

1. Sign in on a tenant host. GET `/api/auth/token` with the live session cookie to receive a JSON object with a `token` field. Keep the response out of logs and shared caches. A compact access JWT cannot mint another JWT.
2. Fetch `/api/auth/jwks` on the issuer's trusted tenant host. Select the matching public key by `kid` and enforce the expected algorithm, issuer, audience, tenant, signature and lifetime. Cache separately by tenant and refresh on unknown key IDs. Set `JwksPath` to change the route under `/api/auth`.
3. Use short lifetimes. Issuance rechecks the SQL session and caps expiry at session expiry. Offline verification can still succeed after sign-out until token expiry or key retirement. Use the session-backed application exchange when each request needs a live revocation check.

The issuer placeholder expands to the validated tenant slug. The default signing algorithm is EdDSA with Ed25519 keys. Additional choices are Ed25519, ES256, ES384, ES512, RS256, PS256, ML-DSA-44, ML-DSA-65 and ML-DSA-87. Check support in each consumer. The first configured algorithm is the default. Others generate a key on first use. Rotation occurs on demand. Preserve old algorithms through the grace period when changing defaults. Newly generated keys use the configured signing and grace windows. Existing rows retain their deadlines. Retired keys immediately leave discovery and verification and are cleaned up on subsequent key generation.

`SetSessionHeader = true` adds `set-auth-jwt` to successful session reads when issuance succeeds. It defaults to false because it exposes a credential to browser scripts. The default lifetime is 15 minutes. Use `Subject` and `Payload` callbacks to select the user identifier and additional claims. Default claims are iss, aud, sub, iat, nbf, exp, jti, tenant_id and, for a session, sid. Callbacks cannot overwrite reserved claims. Keep profile information minimal.

### Trusted signing and verification

Resolve `IJwtServerService` from the current request or a dedicated tenant-bound scope. Only trusted server code may choose a subject or claims. The library maps no HTTP signing or verification endpoint.

```csharp
using Auth.Abstractions;

var jwt = services.GetRequiredService<IJwtServerService>();
var signed = await jwt.SignJwtAsync(new JwtSignRequest("report-worker",
    new Dictionary<string, object?> { ["scope"] = "reports.read" },
    Algorithm: "ES256", Lifetime: TimeSpan.FromMinutes(2)), ct);
if (signed.Value is { } assertion)
{
    var verified = await jwt.VerifyJwtAsync(assertion.Token, ct);
    if (!verified.IsSuccess) throw new InvalidOperationException("Invalid assertion.");
}
```

`KeyId` pins a live key. A missing or retired ID fails without generating a replacement. An optional audience must be configured. A lifetime override can only shorten the configured lifetime. Verification checks the tenant, registered claims and signature using the current key set. Assertions are separate from the ASP.NET session authentication scheme.

To replace persistence, register a scoped `IJwtKeyStore` after AddAuth and preserve tenant filtering and atomic creation. For external signing, supply both `RemoteKeys` and `Sign`. Fetch public keys through a trusted tenant-specific adapter, return the preferred signing key first and mark grace keys with CanSign set to false. The signer receives the tenant, public key and exact signing input and returns raw signature bytes. The plugin checks the result before returning it. The adapter owns remote authentication, timeouts, cache refresh and retirement. Token headers never select a remote URL.

## Generic OAuth

Use Auth.Social to sign in through an external OAuth 2.0 or OpenID Connect client. Apply the `GenericOAuth` SQL migration after `JwtSigningKeys` before upgrading the host. It widens provider IDs in requests, connections and audit events to 64 characters. It adds a nullable tenant setting. Existing Google and Microsoft IDs and session bindings are unchanged. Back up the database before rollout. Downgrade is blocked if any stored provider ID exceeds 16 characters.

Configure a single registry after AddAuth. Resolve credentials from the host's secret store. Keep the Data Protection keys shared across replicas for delegated grants. Register an email sender for local mailbox confirmation and Auth.TwoFactor for the default MFA policy.

```csharp
using Auth.Social;

builder.Services.AddGenericOAuth(options =>
{
    options.ForTenant = (_, slug) => slug == "studio" ? new SocialPolicy
    {
        Callback = new Uri("https://studio.example.test/auth/callback"),
        GenericOAuth =
        [
            OAuthPresets.Keycloak(new Uri("https://id.example.test/realms/studio"),
                new ProviderCredentials(clientId, clientSecret)) with
            {
                AuthorizationParameters = new Dictionary<string, string> { ["prompt"] = "select_account" }
            }
        ]
    } : null;
});
```

If you already call AddSocialLogin, populate GenericOAuth on that same SocialPolicy. Both registrations use the same services. IDs use lowercase ASCII letters, digits, hyphens and underscores. The IDs google and microsoft are reserved. Set genericOAuthEnabled to false in tenant settings to disable all generic providers. Null inherits host configuration. Removing a client or changing its configuration hash invalidates pending flows and prevents access through that binding. Increment Revision when changing mapping or transport callbacks.

### Sign in and link accounts

1. GET `/api/auth/social/providers` on the tenant host. POST `{"provider":"keycloak"}` to `/api/auth/social/start` and navigate to the returned URL. The host issues single-use state, a nonce and S256 PKCE bound to a five-minute browser cookie. Always use the registered callback. A provider-specific Callback overrides the policy default.
2. On the frontend, clear the callback URL and POST code, state and any returned iss value as issuer to `/api/auth/social/complete`. Reject duplicate fields and provider errors. FormPost uses the same completion request after a frontend form relay. Studio's /auth/form-post illustrates a 303 redirect with a fragment. Never log codes or pass them to another origin.
3. Complete socialVerificationRequired through `/api/auth/social/confirm-email` and twoFactorRequired through the returned MFA challenge. An unverified address requires local confirmation. Enable TrustVerifiedEmail only for providers authorized to attest to that mailbox. A matching address alone never links an existing user.
4. For explicit linking, send link and currentPassword on start from the verified owner's session. For invitations supply invitationToken. DisableSignUp blocks new registration. DisableImplicitSignUp requires requestSignUp on start or an invitation. Tenant registration restrictions always apply.
5. POST `{"providerId":"keycloak"}` to `/api/auth/social/logout-url` while signed in with a linked account. Save the URL, sign out locally, then navigate there for provider logout. The host can set EndSession, PostLogoutRedirect or DisableProviderLogout. Local sign-out alone does not end the provider session.

AllowIdpInitiated accepts an exact issuer hint on start from a trusted initiation page. This begins a new flow. Unsolicited callbacks cannot create a session. AllowDirectIdToken accepts idToken in place of code on completion only for a configured asymmetric OIDC client. Use the nonce and state issued by start. Direct sign-in does not create a delegated grant.

### Provider configuration

The defaults use OIDC discovery under Issuer with exact issuer matching and RS256. Pin Authorization, Token and Jwks for explicit endpoints. Discovered destinations must share the issuer origin or an entry in DiscoveryOrigins. Supply trusted HTTPS endpoints and keep redirects disabled. Discovery and signing keys are cached for five minutes. Use IdTokenAlgorithm to pin PS256, ES256 or confidential HS256, HS384 and HS512 web clients. Symmetric keys must have at least 32, 48 and 64 bytes respectively. Discovery headers also apply to same-origin signing keys. FetchUserInfo requires the profile subject to match the signed sub.

For plain OAuth, set OpenIdConnect to false and configure Authorization, Token and UserInfo or GetUserInfo. The default mapper uses id before sub, including numeric IDs. Override MapProfile for a stable account subject and custom claims. Generic connections are scoped by tenant, provider ID, issuer, client ID and subject. Changing identity mapping can require relinking.

Use Scopes, AuthorizationParameters, BasicAuthentication, TokenParameters, DiscoveryHeaders and TokenHeaders for provider-specific requests. Headers are restricted to custom X- names and exclude X-Forwarded- names. Protected authorization fields cannot be overridden. Exchange receives a prepared HTTP request for code redemption and refresh. Its response must use standard token fields. AccessTokenLifetime supplies a fallback when expires_in is absent. Keep credentials out of request logs and browser responses. IProviderTokenService and ILinkedAccounts use the same tenant and owner checks as built-in providers.

OAuthPresets includes Auth0, Gumroad, HubSpot, Keycloak, Line, MicrosoftEntraId, Okta, Patreon, Slack and Yandex. HubSpot requires a host-supplied token inspection callback so sensitive URLs stay out of the shared HTTP pipeline. Entra uses a single directory GUID. LINE web clients need a channel secret of at least 32 bytes. Check the provider's current consent and redirect settings before deployment.


## Sliding tenant sessions

Apply the **SlidingSessions** migration before upgrading the host. It adds nullable workspace defaults and preserves each outstanding refresh credential's expiry. Set `SlidingExpiration = true` to renew a live tenant session on eligible successful authenticated requests. The interval must be positive and shorter than `Lifetime`. When omitted it defaults to one day or half the lifetime, whichever is shorter. A workspace can override the three lifetimes, sliding switch and interval in minutes. An inherited interval too long for the workspace uses the shorter default.

For a four-hour session with a one-hour interval, a request 45 minutes after login leaves the expiry alone. A request two hours after login moves the deadline to hour six. No renewal crosses the absolute cap. No requests means no automatic extension. Background requests can count, so this is not an idle timeout.

Forward all `Set-Cookie` values. Browser-only cookies remain browser-only. Signed session bearer clients must adopt `set-auth-token` when present. Application JWTs cannot renew a cookie. Explicit refresh remains available with sliding disabled.

```csharp
builder.Services.Configure<TenantSessionOptions>(options =>
{
    options.ForTenant = (_, _) => new()
    {
        SlidingExpiration = true,
        Lifetime = TimeSpan.FromDays(7),
        RenewalInterval = TimeSpan.FromDays(1),
        MaximumLifetime = TimeSpan.FromDays(30),
        AccessTokenLifetime = TimeSpan.FromMinutes(15)
    };
    options.ShouldRenew = http => !http.Request.Path.StartsWithSegments("/internal/render");
});
```

Use `ShouldRenew` to exclude server-side rendering, polling or other requests that cannot deliver the updated credential. Keep cookie writes on the browser response. Concurrent renewals use a conditional SQL update. Only the winner writes the renewed cookie. A logout or account switch takes precedence. Legacy sessions with no creation date, platform and impersonation sessions are excluded.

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
