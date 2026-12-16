using Auth.Core;
using Auth.SqlServer;

namespace Auth.AspNetCore;

internal sealed class OperationAuthorizer(AuthDb db, Domain domain, TimeProvider clock)
{
    internal async Task<AuthFailure?> AuthorizeAsync(AuthOperation op, OperationContext client, CancellationToken ct)
    {
        var host = client.Host;
        if (!client.TrustedOrigin) return new(403);
        if (op.Audience == Audience.Tenant)
        {
            var slug = TenantHost.Resolve(host, domain.Value);
            return slug != null && await db.BindAsync(slug, ct) ? null : new(404);
        }
        if (!string.Equals(host, "admin." + domain.Value, StringComparison.OrdinalIgnoreCase))
            return new(404);
        if (op.Audience == Audience.Platform) return null;

        var session = await PlatformSessions.ReadAsync(db, client, clock);
        if (session == null) return new(401);
        client.Administrator = session;
        if (op.Audience == Audience.Administrator) return null;
        var target = TenantHost.Resolve($"{op.Slug}.{domain.Value}", domain.Value);
        if (target == null || !await db.BindPlatformTargetAsync(target, ct)) return new(404);
        return db.Current!.Active || op.Audience == Audience.InactiveWorkspace ? null : new(404);
    }
}
