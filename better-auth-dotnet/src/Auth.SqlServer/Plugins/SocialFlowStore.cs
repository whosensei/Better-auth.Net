using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed class SocialFlowStore(AuthDb db, TimeProvider clock) : ISocialFlowStore
{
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
    }

    public async Task<SocialFlowState?> ConsumeAsync(string hash, bool confirmation, CancellationToken cancellation)
    {
        var now = clock.GetUtcNow();
        var query = db.SocialRequests.Where(x => x.StateHash == hash && x.ExpiresAt > now &&
            (x.SubjectHash != null) == confirmation);
        var row = await query.AsNoTracking().SingleOrDefaultAsync(cancellation);
        if (row == null || await query.ExecuteDeleteAsync(cancellation) != 1) return null;
        return new(row.TenantId, row.StateHash, row.Provider, row.ConfigurationHash, row.Nonce, row.ExpiresAt,
            row.InvitationHash, row.LinkSessionId, row.SubjectHash, row.Email, row.Name, row.ProtectedGrant);
    }

    public Task RemoveAsync(string hash, CancellationToken cancellation) =>
        db.SocialRequests.Where(r => r.StateHash == hash).ExecuteDeleteAsync(cancellation);
}
