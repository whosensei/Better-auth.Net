using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed class ProviderRow : ITenantRow
{
    public Guid TenantId { get; init; }
    public required string Id { get; init; }
    public required string Domain { get; set; }
    public required string ProtectedSettings { get; set; }
    public required string Challenge { get; set; }
    public DateTimeOffset Deadline { get; set; }
    public bool Verified { get; set; }
}

internal sealed class SamlReplay : ITenantRow
{
    public Guid TenantId { get; init; }
    public required string Digest { get; init; }
    public DateTimeOffset Expires { get; init; }
}

internal sealed class ProviderStore(AuthDb db) : IProviderStore
{
    public IReadOnlyList<StoredProvider> Providers => db.Providers;

    public async Task<bool> SaveAsync(StoredProvider p, string? expected, CancellationToken ct)
    {
        if (expected != null)
            return await db.Set<ProviderRow>().Where(r => r.Id == p.Id && r.Challenge == expected)
                .ExecuteUpdateAsync(s => s.SetProperty(r => r.Domain, p.Domain)
                    .SetProperty(r => r.ProtectedSettings, p.ProtectedSettings)
                    .SetProperty(r => r.Challenge, p.Challenge).SetProperty(r => r.Deadline, p.Deadline)
                    .SetProperty(r => r.Verified, p.Verified), ct) == 1;
        db.Add(new ProviderRow { TenantId = db.Current!.Id, Id = p.Id, Domain = p.Domain,
            ProtectedSettings = p.ProtectedSettings, Deadline = p.Deadline, Challenge = p.Challenge });
        await db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<bool> DeleteAsync(string id, string challenge, CancellationToken ct) =>
        await db.Set<ProviderRow>().Where(p => p.Id == id && p.Challenge == challenge).ExecuteDeleteAsync(ct) == 1;

    public async Task<bool> ReserveAsync(string hash, DateTimeOffset expires, DateTimeOffset now, CancellationToken ct)
    {
        var entries = db.Set<SamlReplay>();
        await entries.Where(e => e.Expires <= now).ExecuteDeleteAsync(ct);
        return await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO auth.SamlReplays (TenantId, Digest, Expires)
            SELECT {db.Current!.Id}, {hash}, {expires}
            WHERE NOT EXISTS (SELECT 1 FROM auth.SamlReplays WITH (UPDLOCK,HOLDLOCK)
                WHERE TenantId = {db.Current.Id} AND Digest = {hash})
            """, ct) == 1;
    }

    public async Task RevokeAsync(string policy, Guid owner, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await db.TwoFactorStates.Where(t => t.UserId == owner && t.SocialProvider == policy)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.ChallengeHash, (string?)null), ct);
        await db.Sessions.Where(s => s.UserId == owner && s.SocialProvider == policy).ExecuteDeleteAsync(ct);
        await transaction.CommitAsync(ct);
    }
}
