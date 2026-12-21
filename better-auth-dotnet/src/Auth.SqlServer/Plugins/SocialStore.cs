using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed class SocialStore(AuthDb db, TimeProvider clock) : ISocialStore
{
    private static ProviderLink Link(SocialAccount a) =>
        new(a.AccountId, a.UserId, a.Provider, a.SubjectHash, a.LinkedAt, a.ProtectedGrant);

    public async Task<(ProviderLink? Account, PluginUser? User)> FindAsync(string provider, string subject,
        CancellationToken cancellation)
    {
        var row = await db.SocialAccounts.Include(a => a.User)
            .SingleOrDefaultAsync(a => a.Provider == provider && a.SubjectHash == subject, cancellation);
        return row == null ? (null, null) : (Link(row), ProfileMapping.Snapshot(row.User));
    }

    public async Task<IReadOnlyList<ProviderLink>> ListAsync(Guid userId, CancellationToken cancellation) =>
        (await db.SocialAccounts.AsNoTracking().Where(a => a.UserId == userId)
            .OrderBy(a => a.Provider).ToListAsync(cancellation)).Select(Link).ToArray();

    public async Task<ProviderLink?> LockAsync(Guid userId, ProviderTokenRequest request, CancellationToken cancellation)
    {
        var query = db.SocialAccounts.FromSql($"""
            SELECT * FROM [auth].[SocialAccounts] WITH (UPDLOCK, ROWLOCK)
            WHERE TenantId = {db.Current!.Id} AND UserId = {userId}
            """);
        if (request.AccountId is Guid id) query = query.Where(a => a.AccountId == id);
        if (request.ProviderId != null) query = query.Where(a => a.Provider == request.ProviderId);
        var row = await query.SingleOrDefaultAsync(cancellation);
        return row == null ? null : Link(row);
    }

    public void Add(ProviderLink link) => db.SocialAccounts.Add(new SocialAccount
    {
        TenantId = db.Current!.Id, AccountId = link.AccountId, UserId = link.UserId, LinkedAt = link.LinkedAt,
        Provider = link.Provider, SubjectHash = link.SubjectHash, ProtectedGrant = link.ProtectedGrant
    });

    public void UpdateGrant(ProviderLink link, string? protectedGrant) =>
        db.SocialAccounts.Local.Single(a => a.AccountId == link.AccountId && a.UserId == link.UserId)
            .ProtectedGrant = protectedGrant;

    public Task SaveAsync(CancellationToken cancellation) => db.SaveChangesAsync(cancellation);

    public async Task<bool> ReserveOwnerAsync(PluginUser user, CancellationToken cancellation)
    {
        var version = Guid.NewGuid();
        var now = clock.GetUtcNow();
        return await db.Users.Where(u => u.Id == user.Id && !(u.SuspendedUntil > now) &&
                u.CredentialVersion == user.CredentialVersion)
            .ExecuteUpdateAsync(set => set.SetProperty(u => u.CredentialVersion, version), cancellation) == 1;
    }

    public async Task UnlinkAsync(ProviderLink link, CancellationToken cancellation)
    {
        await db.SocialAccounts.Where(a => a.UserId == link.UserId && a.AccountId == link.AccountId)
            .ExecuteDeleteAsync(cancellation);
        await db.Sessions.Where(x => x.UserId == link.UserId).ExecuteDeleteAsync(cancellation);
    }

    public Task<bool> IsEnabledAsync(string provider, CancellationToken cancellation) =>
        db.Tenants.AnyAsync(t => t.Id == db.Current!.Id && t.Active &&
            ((provider == "google" && t.GoogleEnabled != false) ||
             (provider == "microsoft" && t.MicrosoftEnabled != false) ||
             (provider != "google" && provider != "microsoft" && t.GenericOAuthEnabled != false)), cancellation);
}
