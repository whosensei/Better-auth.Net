using Auth.Core.Sessions;
using Auth.SqlServer;
using Microsoft.Extensions.Options;

namespace Auth.AspNetCore;

internal sealed class TenantSessionPolicy(AuthDb db, IOptionsSnapshot<TenantSessionOptions> options)
{
    internal TimeSpan LastSeenInterval => options.Value.LastSeenInterval;
    private SessionPolicy? current;
    internal SessionPolicy Current => current ??= Resolve();

    private SessionPolicy Resolve()
    {
        var tenant = db.Current!;
        var policy = options.Value.ForTenant(tenant.Id, tenant.Slug);
        if (tenant.SessionLifetimeMinutes is int lifetime && tenant.MaximumSessionMinutes is int maximum &&
            tenant.AccessTokenMinutes is int access)
            policy = new SessionPolicy
            {
                Lifetime = TimeSpan.FromMinutes(lifetime),
                MaximumLifetime = TimeSpan.FromMinutes(maximum),
                AccessTokenLifetime = TimeSpan.FromMinutes(access),
                SlidingExpiration = tenant.SlidingExpiration ?? policy.SlidingExpiration,
                RenewalInterval = tenant.RenewalIntervalMinutes is int minutes ? TimeSpan.FromMinutes(minutes)
                    : policy.RenewalInterval < TimeSpan.FromMinutes(lifetime) ? policy.RenewalInterval : null
            };
        policy.Validate();
        return policy;
    }
}
