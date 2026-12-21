using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed class ApiKeyStore(AuthDb db) : IApiKeyStore
{
    private DbSet<ApiCredential> Keys => db.Set<ApiCredential>();
    private static ApiKeyInfo Info(ApiCredential row) => new(row.Id, row.UserId, row.Name, row.Start, row.Enabled,
        row.Permissions, row.CreatedAt, row.ExpiresAt, row.LastUsedAt, row.Remaining, row.Metadata, row.LastRefillAt, row.ConfigId, row.OrganizationId);

    public Task AddAsync(ApiKeyInfo info, string hash, CancellationToken ct)
    {
        Keys.Add(new ApiCredential { TenantId = db.Current!.Id, UserId = info.UserId, OrganizationId = info.OrganizationId, ConfigId = info.ConfigId, Id = info.Id, Name = info.Name,
            KeyHash = hash, Start = info.Start, Enabled = true, CreatedAt = info.CreatedAt, WindowStart = info.CreatedAt,
            Metadata = info.Metadata, Permissions = info.Permissions, Remaining = info.Remaining, ExpiresAt = info.ExpiresAt });
        return db.SaveChangesAsync(ct);
    }

    private IQueryable<ApiCredential> Owned(KeyOwners owner) => Keys.Where(k =>
        k.UserId == owner.User || k.OrganizationId.HasValue && owner.Organizations.Contains(k.OrganizationId.Value));

    public async Task<IReadOnlyList<ApiKeyInfo>> ListAsync(KeyOwners owner, Guid? organizationId, string? configId, CancellationToken ct) =>
        (await Owned(owner).AsNoTracking().Where(k => k.OrganizationId == organizationId &&
            (configId == null || k.ConfigId == configId)).OrderByDescending(k => k.CreatedAt)
            .ToListAsync(ct)).Select(Info).ToArray();

    public async Task<ApiKeyInfo?> GetAsync(KeyOwners owner, Guid id, CancellationToken ct) =>
        await Owned(owner).SingleOrDefaultAsync(k => k.Id == id, ct) is { } row ? Info(row) : null;

    public Task UpdateAsync(ApiKeyInfo info, CancellationToken ct)
    {
        var row = Keys.Local.Single(k => k.Id == info.Id && k.UserId == info.UserId);
        row.Name = info.Name;
        row.Metadata = info.Metadata;
        row.Permissions = info.Permissions;
        row.Enabled = info.Enabled;
        return db.SaveChangesAsync(ct);
    }

    public Task<int> DeleteAsync(KeyOwners owner, Guid? id, DateTimeOffset now, CancellationToken ct) =>
        Owned(owner).Where(k => id == null ? k.ExpiresAt <= now : k.Id == id).ExecuteDeleteAsync(ct);

    public async Task<AuthResult<ApiKeyPrincipal>> ConsumeAsync(string hash, DateTimeOffset now, Func<ApiKeyInfo, KeyBudget?> resolve,
        Func<ApiKeyInfo,bool> authorize, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var row = await Keys.FromSql($"""
            SELECT * FROM auth.ApiKeys WITH (UPDLOCK, ROWLOCK)
            WHERE TenantId = {db.Current!.Id} AND KeyHash = {hash}
            """).Include(k => k.User).SingleOrDefaultAsync(ct);
        if (row == null || !row.Enabled || row.User?.SuspendedUntil > now || row.ExpiresAt <= now ||
            await db.Set<DirectoryUser>().AnyAsync(u => u.UserId == row.UserId, ct) &&
            !await db.ActiveAssignments.AnyAsync(u => u.UserId == row.UserId, ct)) return new(401, null);
        if (resolve(Info(row)) is not { } budget) return new(401, null);
        var (limit, window, refillSeconds, refillAmount) = budget;
        if (row.Remaining.HasValue && refillSeconds is > 0 && refillAmount is > 0 &&
            now >= (row.LastRefillAt ?? row.CreatedAt).AddSeconds(refillSeconds.Value))
        {
            row.Remaining = refillAmount.Value;
            row.LastRefillAt = now;
        }
        if (row.Remaining <= 0) return new(401, null);
        if (!authorize(Info(row))) return new(403, null);
        if (now >= row.WindowStart.Add(window))
        {
            row.WindowStart = now;
            row.Requests = 0;
        }
        if (row.Requests >= limit)
            return new(429, null, "RATE_LIMITED", (int)Math.Ceiling((row.WindowStart.Add(window) - now).TotalSeconds));
        row.Requests++;
        row.Remaining--;
        row.LastUsedAt = now;
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return new(200, new(row.TenantId, row.UserId, row.Id, row.Permissions, row.ConfigId, row.OrganizationId));
    }
}
