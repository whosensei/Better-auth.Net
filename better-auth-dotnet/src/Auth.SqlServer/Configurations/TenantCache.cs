using Auth.Core.Caching;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

public sealed partial class AuthDb
{
    private async Task<bool> BindCachedAsync(string slug, IAuthReadCache cache, CancellationToken cancellation)
    {
        // Binding precedes the tenant filter. Correlate the existence check to the active SQL row.
        // Provider changes are independent of the tenant version and must always be read live.
        var stamp = await Tenants.AsNoTracking().Where(t => t.Slug == slug && t.Active)
            .Select(t => new
            {
                t.Id, t.Version,
                HasProviders = Set<ProviderRow>().IgnoreQueryFilters().Any(p => p.TenantId == t.Id)
            }).SingleOrDefaultAsync(cancellation);
        if (stamp == null) return false;

        var key = $"tenant:{Convert.ToHexString(stamp.Version)}";
        var tenant = await cache.ReadAsync<Tenant>(stamp.Id, key, cancellation);
        if (tenant is not { Active: true } || tenant.Id != stamp.Id ||
            !tenant.Version.SequenceEqual(stamp.Version) || !string.Equals(tenant.Slug, slug, StringComparison.OrdinalIgnoreCase))
        {
            tenant = await Tenants.AsNoTracking().SingleOrDefaultAsync(
                t => t.Id == stamp.Id && t.Slug == slug && t.Active, cancellation);
            if (tenant == null) return false;
            // A concurrent edit may have advanced the version since the first query.
            await cache.WriteAsync(tenant.Id, $"tenant:{Convert.ToHexString(tenant.Version)}", tenant,
                TimeSpan.FromMinutes(10), cancellation);
        }
        Current = tenant;
        if (stamp.HasProviders) await LoadProvidersAsync(cancellation);
        return true;
    }
}
