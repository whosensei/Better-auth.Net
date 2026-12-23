# Device sessions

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

Register the optional extension after AddAuth with a dedicated random key of at least 32 bytes loaded from secret configuration.

```csharp
builder.Services.AddAuthBearer(signingKey, options =>
{
    options.RequireSignature = true;
    options.CookiePrefix = "better-auth";
    options.EnabledForTenant = slug => slug == "studio";
});
```

Successful session issuance or renewal returns a signed credential in `set-auth-token`. Keep it secret. Send it unchanged as a Bearer credential in Authorization on the same tenant host. Complete MFA before expecting a credential. Signing out revokes the session. Existing SQL session policy applies without a schema change.

By default unsigned session values are accepted. RequireSignature also rejects legacy unsigned cookies. PreviousSigningKeys supports rollover. A live cookie survives an invalid session bearer unless AllowCookieFallback is false. Two different live sessions return 400 with CONFLICTING_SESSION_CREDENTIALS. Compact application JWTs never use cookie fallback.

A browser that reads the response header can access the full session credential. Keep this header out of browser proxies and logs. Native hosts can use a scoped SessionBearerClient with IAuthContext.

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
