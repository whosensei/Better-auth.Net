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

    public async Task<bool> SaveAsync(StoredProvider p, string? expected, int limit, CancellationToken ct)
    {
        if (expected != null)
            return await db.Set<ProviderRow>().Where(r => r.Id == p.Id && r.Challenge == expected)
                .ExecuteUpdateAsync(s => s.SetProperty(r => r.Domain, p.Domain)
                    .SetProperty(r => r.ProtectedSettings, p.ProtectedSettings)
                    .SetProperty(r => r.Challenge, p.Challenge).SetProperty(r => r.Deadline, p.Deadline)
                    .SetProperty(r => r.Verified, p.Verified), ct) == 1;
        // Serialize competing inserts for this tenant, including pending challenges.
        return await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO auth.SsoProviders (TenantId, Id, Domain, ProtectedSettings, Challenge, Deadline, Verified)
            SELECT {db.Current!.Id}, {p.Id}, {p.Domain}, {p.ProtectedSettings}, {p.Challenge}, {p.Deadline}, {p.Verified}
            WHERE (SELECT COUNT(*) FROM auth.SsoProviders WITH (UPDLOCK,HOLDLOCK)
                   WHERE TenantId = {db.Current.Id}) < {limit}
              AND NOT EXISTS (SELECT 1 FROM auth.SsoProviders WITH (UPDLOCK,HOLDLOCK)
                              WHERE TenantId = {db.Current.Id} AND Id = {p.Id})
            """, ct) == 1;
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

    public void SetSessionIndex(string hash) => db.SamlIndexHash = hash;

    public async Task RevokeAsync(string policy, Guid owner, CancellationToken ct, string[]? indexes = null)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var challenges = db.TwoFactorStates.Where(t => t.UserId == owner && t.SocialProvider == policy);
        var sessions = db.Sessions.Where(s => s.UserId == owner && s.SocialProvider == policy);
        if (indexes is { Length: > 0 })
        {
            challenges = challenges.Where(t => t.SamlIndexHash == null || indexes.Contains(t.SamlIndexHash));
            sessions = sessions.Where(s => s.SamlIndexHash == null || indexes.Contains(s.SamlIndexHash));
        }
        await challenges.ExecuteUpdateAsync(s => s.SetProperty(t => t.ChallengeHash, (string?)null), ct);
        await sessions.ExecuteDeleteAsync(ct);
        await transaction.CommitAsync(ct);
    }
}
