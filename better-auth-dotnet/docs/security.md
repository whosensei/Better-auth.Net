# Tenant security

Reference `Auth.Security`, apply migrations through `SessionProfileVersion` to the shared SQL Server database, then register the plugin after `AddAuth`. Both the sample host and demo enable it. Omitting the plugin omits these protections.

The plugin references Auth.Core for its library contracts. AddAuth registers a scoped ISecurityStore implemented by AuthDb. AddAuthSecurity registers ISecurityGuard. The host normalizes recipients and supplies the operation metadata. The guard evaluates policy and reserves attempts through the store. Every counter reservation commits independently so a rejected sign-in still counts. Alternate stores must isolate tenant and platform counters, serialize first insert and increment, and honor generation-specific resets.

```csharp
using Auth.Security;

builder.Services.AddAuthSecurity(options =>
    options.UseConfiguration(builder.Configuration.GetSection("Security")));
```

## Optional Redis counters

Without Redis registration, SQL Server handles every counter. To move counters to Redis, reference the matching version of `Auth.Redis` in the host and add this after `AddAuth` and `AddAuthSecurity`.

```csharp
using Auth.Redis;

if (builder.Configuration.GetConnectionString("Redis") is { Length: > 0 } redis)
    builder.Services.AddAuthRedis(redis, keyPrefix: "orders:production:auth");
```

Supply `ConnectionStrings__Redis` through the host secret store. Use the same prefix and Redis database on all replicas, and a different prefix per application and environment. The provider shares one connection per service provider. It replaces `ISecurityCounterStore` for request, delivery, password and guest limits. SQL Server still supplies tenant policy, session validation, revocation and audit. Counter storage uses the existing schema.

Redis runs single-key Lua scripts for reservation and generation-checked reset. Each key includes the prefix, version, platform or tenant scope and hashed bucket. Redis measures the window with a key expiry. The final admitted password attempt starts the lock duration. Use a protected Redis deployment with persistence and no eviction. A lost key resets that budget. Allow script execution and the hash, expiration and delete commands used by the scripts.

A Redis outage denies affected requests. Auth operations return HTTP 503 with `SECURITY_COUNTER_UNAVAILABLE` when a counter command fails. Guest authorization denies access. There is no automatic switch to SQL. Switching providers or changing prefixes does not copy active counters. Coordinate the cutover across replicas and account for existing lockouts before serving traffic.

## Optional Redis read caches

Apply the `SessionProfileVersion` SQL migration before deploying this build, including hosts that only use SQL Server. It adds a SQL-generated row version to `auth.Users` and leaves the existing write concurrency checks unchanged. Redis is optional. The two-argument registration above still enables counters only.

All read caches default to off. Enable the options you need in a single registration.

```csharp
using Auth.Redis;

if (builder.Configuration.GetConnectionString("Redis") is { Length: > 0 } redis)
    builder.Services.AddAuthRedis(redis, "orders:production:auth", new AuthRedisOptions
    {
        CacheTenants = true,
        CacheSessions = true,
        CacheApiKeys = true,
        CachePermissions = true,
        CacheTemporaryState = true,
        UseCounters = true
    });
```

- `CacheTenants` reads the active tenant ID and row version from SQL on each binding. A settings update selects a new key immediately. Tenant settings expire from Redis after ten minutes. Provider records stay in SQL. An existence check in the binding query skips a separate provider lookup for tenants without providers.
- `CacheSessions` stores the public user profile for up to five minutes, bounded by the session deadline at fill time. Every authentication still checks the live session, credential version, suspension, MFA, directory access and applicable policy. The key includes the tenant, session, user and current SQL profile version. A revoked session cannot select a cached profile. New requests observe committed changes without waiting for expiration or a cache deletion event.
- `CacheApiKeys` caches an encrypted key ID, SQL row version and permission list for at most five minutes. Each verification locks the live key row, checks the digest, status, expiry, suspension and directory assignment, and requires the same version before reusing permissions. The host still authorizes each use. SQL charges the request and quota atomically. The new version is published after commit. Changing or deleting a key takes effect on the next verification. Redis never stores the raw API key.
- `CachePermissions` caches grant groups for up to five minutes only for an `IVersionedPermissionProvider`. Each check reads the authoritative grant revision, then evaluates service, action and ownership. Change the revision atomically with every grant input. Use a unique revision for each change and throw if the source is unavailable. Existing `IPermissionProvider` implementations, reloadable group configuration and SCIM directory checks stay live.
- `CacheTemporaryState` caches protected social authorization requests and federation nonces until their own expiry. A matching, unexpired SQL row must be deleted exactly once for a callback to succeed. Confirmation emails, provider grants, OTPs and recovery proofs remain SQL-only.
- `UseCounters` defaults to true. Set it to false to keep rate limits and lockouts in SQL while caching reads. Read errors, missing entries and invalid payloads fall back to SQL. Redis-backed counters still deny requests during an outage.

ASP.NET Core Data Protection encrypts and authenticates each cached value for its exact key. Share a protected key ring and application name across replicas. Isolate environments with distinct prefixes and change the prefix after restoring an older database. Retired entries expire automatically. No session tokens, password hashes or provider credentials are cached. SQL must remain available.

A cold cache can add SQL reads and Redis calls. Measure latency under your workload before enabling a cache. The session profile cache reduces data returned by SQL on a hit. It always retains a session validation query.

## Activity writes and Redis metrics

Session activity writes default to once per minute. A conditional SQL update lets one concurrent request advance the timestamp. To write less often, choose a minimum interval between one minute and one day. This setting works with or without Redis. Device lists can show older activity. Expiration, renewal, revocation and API key usage accounting retain their own timing.

```csharp
builder.Services.Configure<TenantSessionOptions>(options =>
    options.LastSeenInterval = TimeSpan.FromMinutes(5));
```

Subscribe to the `Auth.Redis` .NET meter with a metrics collector. The counter `auth.redis.operations` and millisecond histogram `auth.redis.duration` use the labels `area`, `operation` and `result`. A read hit means the protected payload decoded. SQL can still reject an outdated key or a consumed challenge. Compare end-to-end latency with SQL alone before rolling out. An API key hit saves permission data transfer and parsing but still requires a locked read and a usage write.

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

Host configuration supplies defaults for request budgets and screening. The [tenant policy groups](using-services.md#tenant-settings) override those defaults. The four tenant password fields always come from SQL Server and override any values in the host callback. Platform sign-in, bootstrap and operations without a tenant use a separate platform policy. Managing a particular tenant uses its policy after platform authorization and binding.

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
