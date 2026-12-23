using Auth.Core.Caching;
using Auth.Core.Credentials;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed class SocialFlowStore(AuthDb db, TimeProvider clock, IAuthReadCache? cache = null) : ISocialFlowStore
{
    private static string Address(string hash) => "social:" + OpaqueToken.Hash(hash);

    public async Task AddAsync(SocialFlowState flow, CancellationToken cancellation)
    {
        var now = clock.GetUtcNow();
        await db.SocialRequests.Where(x => x.ExpiresAt <= now).ExecuteDeleteAsync(cancellation);
        db.SocialRequests.Add(new SocialRequest
        {
            TenantId = flow.TenantId, StateHash = flow.StateHash, Provider = flow.Provider,
            ConfigurationHash = flow.ConfigurationHash, Nonce = flow.Nonce, ExpiresAt = flow.ExpiresAt,
            InvitationHash = flow.InvitationHash, LinkSessionId = flow.LinkSessionId, SubjectHash = flow.SubjectHash,
            Email = flow.Email, Name = flow.Name, ProtectedGrant = flow.ProtectedGrant
        });
        await db.SaveChangesAsync(cancellation);
        // Confirmation flows may carry provider grants and email addresses. Keep them SQL-only.
        if (cache?.CacheTemporaryState == true && db.Database.CurrentTransaction == null &&
            flow is { SubjectHash: null, ProtectedGrant: null, Email: null, Name: null })
            await cache.WriteAsync(flow.TenantId, Address(flow.StateHash), flow,
                flow.ExpiresAt - clock.GetUtcNow(), cancellation);
    }

    public async Task<SocialFlowState?> ConsumeAsync(string hash, bool confirmation, CancellationToken cancellation)
    {
        var cached = !confirmation && cache?.CacheTemporaryState == true
            ? await cache.ReadAsync<SocialFlowState>(db.Current!.Id, Address(hash), cancellation) : null;
        var now = clock.GetUtcNow();
        var query = db.SocialRequests.Where(x => x.StateHash == hash && x.ExpiresAt > now &&
            (x.SubjectHash != null) == confirmation);
        // The SQL delete is the single-use gate even if Redis retains the entry until expiry.
        if (cached != null && cached.TenantId == db.Current!.Id && cached.StateHash == hash && cached.ExpiresAt > now)
        {
            var consumed = await query.Where(x => x.Nonce == cached.Nonce && x.Provider == cached.Provider &&
                x.ConfigurationHash == cached.ConfigurationHash && x.ExpiresAt == cached.ExpiresAt &&
                x.LinkSessionId == cached.LinkSessionId && x.InvitationHash == cached.InvitationHash)
                .ExecuteDeleteAsync(cancellation);
            return consumed == 1 ? cached : null;
        }
        var row = await query.AsNoTracking().SingleOrDefaultAsync(cancellation);
        if (row == null || await query.ExecuteDeleteAsync(cancellation) != 1) return null;
        return new(row.TenantId, row.StateHash, row.Provider, row.ConfigurationHash, row.Nonce, row.ExpiresAt,
            row.InvitationHash, row.LinkSessionId, row.SubjectHash, row.Email, row.Name, row.ProtectedGrant);
    }

    public Task RemoveAsync(string hash, CancellationToken cancellation) =>
        db.SocialRequests.Where(r => r.StateHash == hash).ExecuteDeleteAsync(cancellation);
}
