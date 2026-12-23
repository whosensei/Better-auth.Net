# Auth.Redis

Share counters or cache selected reads across replicas. SQL still validates sessions.

## Integration checklist

1. Follow the [host setup](../../INTEGRATION.md). Reference [Auth.Redis](../../src/Auth.Redis/Auth.Redis.csproj) at the host's Auth version. This plugin is optional.
2. Find the host's existing registrations before adding `AddAuthRedis`. See [shared module setup](modules.md) for policy callbacks and [routes](routes.md) for HTTP operations. Enable only the requested features.
3. Exercise a cache miss and hit. Verify revoked sessions stay invalid and counter failures deny affected requests.

## Shared storage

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
