# Auth.Security

Limit attempts and enforce password policies.

## Integration checklist

1. Follow the [host setup](../../INTEGRATION.md). Reference [Auth.Security](../../src/Auth.Security/Auth.Security.csproj) at the host's Auth version. This plugin is optional.
2. Find the host's existing registrations before adding `AddAuthSecurity`. See [shared module setup](modules.md) for policy callbacks and [routes](routes.md) for HTTP operations. Enable only the requested features.
3. Exercise a configured limit with disposable accounts and verify tenant isolation.

## Tenant security

Reference `Auth.Security`, apply migrations through `SessionProfileVersion` to the shared SQL Server database, then register the plugin after `AddAuth`. Both the sample host and demo enable it. Omitting the plugin omits these protections.

The plugin references Auth.Core for its library contracts. AddAuth registers a scoped ISecurityStore implemented by AuthDb. AddAuthSecurity registers ISecurityGuard. The host normalizes recipients and supplies the operation metadata. The guard evaluates policy and reserves attempts through the store. Every counter reservation commits independently so a rejected sign-in still counts. Alternate stores must isolate tenant and platform counters, serialize first insert and increment, and honor generation-specific resets.

```csharp
using Auth.Security;

builder.Services.AddAuthSecurity(options =>
    options.UseConfiguration(builder.Configuration.GetSection("Security")));
```

See [Redis](redis.md) for counters, read caches and activity writes.

## Password expiration and lockout

In the platform admin UI, open a workspace and choose **Settings → Password policy**. You can also enter its exact slug on the workspace list and select **Open settings**. Enter expiry in days or leave it blank for no expiry. Set the number of failed attempts, counting window and lock duration, then choose **Save settings**.

The protected `GET /api/platform/tenants/{slug}` returns `passwordPolicy`. Include that object with the existing sign-in settings when posting to `/api/platform/tenants/{slug}/settings`. Omitting the object preserves the policy. An example for a 90-day lifetime and three attempts follows.

```json
{
  "passwordLifetimeSeconds": 7776000,
  "failureLimit": 3,
  "failureWindowMinutes": 10,
  "lockDurationMinutes": 15
}
```

SQL Server stores these fields in `auth.Tenants`. Existing and new tenants start with expiry disabled, five failures in ten minutes and a 15-minute lock. The migration does not import previous file overrides. The API accepts 1–100 attempts, 1–43,200 minutes per window or lock, and a lifetime of 1 second to 3,650 days or null. Enable credential email delivery before enabling expiry. A tenant policy change takes effect on the next request. Existing counter deadlines are retained until reset or expiry.

The earlier `PasswordChangeDates` migration initializes existing password dates to the migration time. New passwords are dated on creation, change and reset. Signing in or transparently rehashing a credential preserves its age. The current policy applies on the next password check. Correct but expired credentials return HTTP 403 with `PASSWORD_EXPIRED` before a session or MFA challenge is issued. Expiration and lockout affect password checks only. Existing sessions and social sign-in continue under their own policies.

Signed-in users can change an expired password. Signed-out users need the password reset flow, so configure credential email delivery before enabling expiration. With expiration enabled, choosing the current password returns `PASSWORD_REUSED`. For a platform administrator, supply `Bootstrap__Email` and `Bootstrap__Password` securely and run the host once with `reset-admin-password` from a trusted environment. This command requires an existing administrator, replaces the password, revokes platform sessions and clears the lock.

Host configuration supplies defaults for request budgets and screening. The [tenant policy groups](services.md) override those defaults. The four tenant password fields always come from SQL Server and override any values in the host callback. Platform sign-in, bootstrap and operations without a tenant use a separate platform policy. Managing a particular tenant uses its policy after platform authorization and binding.

## Defaults

| Budget | Key within scope | Default |
| --- | --- | --- |
| Authentication requests | Client address | 300 per minute |
| POST requests | Route template and client address | 30 per minute |
| Password reset and verification emails | Route and normalized destination | 3 per minute |
| Password checks | Normalized account across addresses | 5 attempts in 10 minutes, then a 15-minute lock |

Windows start with the first attempt. Request limits use fixed windows. Password attempts reserve a slot before hashing, including for unknown accounts. Confirming a current password and signing in share an account counter. Correct verification clears that window, even when MFA remains outstanding. Resetting the password clears the lock. Blocked retries do not extend it. A client receives HTTP 429, `Retry-After` in seconds and `TOO_MANY_REQUESTS`. An intentional lockout can temporarily prevent legitimate sign-in. Keep recovery available and monitor throttling.

By default, all instances share SQL Server counters. The composite key combines a tenant GUID or platform scope with a SHA-256 digest of the budget key. Treat these predictable digests as sensitive data. Expired rows stop counting immediately and are removed opportunistically in bounded batches during traffic. For inactive tenants include expired rows in your database retention procedure. Synchronize application clocks.

These filters cover mapped auth endpoints after request binding and scope checks. Protect unrelated application routes, invalid traffic and request sizes at the host or gateway. Configure ASP.NET Core forwarded headers only for known proxies before auth. The plugin reads `RemoteIpAddress` and groups missing addresses together. The local Next.js proxy shares one loopback address.

## New passwords

Registration, administrator provisioning, invitations, password change, reset and offline platform bootstrap screen new passwords. Existing credentials are not sent for screening during sign-in. A rejection returns HTTP 400 with `PASSWORD_COMPROMISED` and leaves a valid reset or invitation token usable.

The bundled offline list contains only 19 common values. Before production, supply a maintained corpus through `BlockedPasswordHashes` (uppercase SHA-256 hexadecimal of exact UTF-8 passwords) or enable `CheckPwnedPasswords`. The latter sends the first five SHA-1 hex characters to the [Pwned Passwords range service](https://haveibeenpwned.com/API/v3#PwnedPasswords), requests padding and compares suffixes locally. Review outbound telemetry and proxy logs for prefixes. Password storage continues to use ASP.NET Core Identity. An unavailable or malformed response blocks the change with HTTP 503 and `PASSWORD_CHECK_UNAVAILABLE`. Offline bootstrap throws on either failure.

Tests use a simulated range service and real SQL Server. See [NIST password guidance](https://pages.nist.gov/800-63-4/sp800-63b.html) and [OWASP login throttling guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#login-throttling) when choosing deployment policies.

## Google reCAPTCHA

Register `AddGoogleRecaptcha` from Auth.Security separately from `AddAuthSecurity`. Return null to disable verification for a tenant. Supply the secret from server-side configuration.

```csharp
builder.Services.AddGoogleRecaptcha(slug => slug == "studio" ? new GoogleRecaptchaOptions
{
    SecretKey = secret,
    AllowedHostnames = ["studio.example.com"],
    Endpoints = ["/sign-in/email"],
    ExpectedAction = _ => "sign_in",
    MinScore = 0.5
} : null);
```

Without an endpoint override the defaults are email registration, email and username sign-in, and password reset requests. For v3 use a separate expected action for each route. For v2 omit the action callback. Send a fresh proof in the `x-captcha-response` header. A missing proof returns 400, rejection returns 403 and a provider outage returns 503. Tenant web operations use these checks. Platform and trusted non-web clients are excluded.
