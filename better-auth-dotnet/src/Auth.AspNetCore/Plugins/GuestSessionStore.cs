using Auth.Core;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class GuestSessionStore(AuthDb db, Domain domain, TimeProvider clock) : IGuestSessionStore
{
    public async Task<Guid?> BindAsync(string host, CancellationToken cancellation) =>
        TenantHost.Resolve(host, domain.Value) is { } slug && await db.BindAsync(slug, cancellation)
            ? db.Current!.Id : null;

    public async Task CreateAsync(string hash, DateTimeOffset expires, CancellationToken cancellation)
    {
        var tenant = db.Current!.Id;
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            DELETE TOP (64) FROM auth.GuestSessions
            WHERE TenantId = {tenant} AND ExpiresAt <= {clock.GetUtcNow()}
            """, cancellation);
        db.GuestSessions.Add(new() { TenantId = tenant, TokenHash = hash, ExpiresAt = expires });
        await db.SaveChangesAsync(cancellation);
    }

    private IQueryable<GuestSession> Live(string hash)
    {
        var now = clock.GetUtcNow();
        return db.GuestSessions.Where(row => row.TokenHash == hash && row.ExpiresAt > now);
    }

    public Task<bool> ExistsAsync(string hash, CancellationToken cancellation) =>
        Live(hash).AnyAsync(cancellation);

    public Task RevokeAsync(string hash, CancellationToken cancellation) =>
        db.GuestSessions.Where(row => row.TokenHash == hash).ExecuteDeleteAsync(cancellation);
}
