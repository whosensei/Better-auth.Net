using Auth.Core.Caching;
using Auth.Core.Credentials;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed class ApiKeyStore(AuthDb db, TimeProvider clock, IAuthReadCache? cache = null) : IApiKeyStore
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
        var tenant = db.Current!.Id;
        var address = cache?.CacheApiKeys == true ? "api-key:" + OpaqueToken.Hash(hash) : null;
        // Never wait on Redis while holding a key lock. A cached projection is only a candidate.
        var candidate = address == null ? null : await cache!.ReadAsync<KeyGrants>(tenant, address, ct);
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var locked = Keys.FromSql($"""
            SELECT * FROM auth.ApiKeys WITH (UPDLOCK, ROWLOCK)
            WHERE TenantId = {tenant} AND KeyHash = {hash}
            """).Where(k => k.Enabled && (k.ExpiresAt == null || k.ExpiresAt > now) &&
                (k.UserId == null || k.User != null && (k.User.SuspendedUntil == null || k.User.SuspendedUntil <= now) &&
                (!db.Set<DirectoryUser>().Any(u => u.UserId == k.UserId) ||
                    db.ActiveAssignments.Any(u => u.UserId == k.UserId))));
        var row = candidate == null ? null : await ReadMatchingAsync(locked, candidate, ct);
        row ??= await locked.SingleOrDefaultAsync(ct);
        // Cache I/O and lock contention must not extend a key past its deadline.
        if (row == null || row.ExpiresAt <= clock.GetUtcNow()) return new(401, null);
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
        // Charging a use advances the rowversion too. Publish only the committed generation.
        if (address != null && !ct.IsCancellationRequested)
        {
            var lifetime = TimeSpan.FromMinutes(5);
            var committed = clock.GetUtcNow();
            if (row.ExpiresAt is { } expiry && expiry - committed < lifetime) lifetime = expiry - committed;
            await cache!.WriteAsync(tenant, address, new KeyGrants(row.Id, row.Version, row.Permissions), lifetime, CancellationToken.None);
        }
        return new(200, new(row.TenantId, row.UserId, row.Id, row.Permissions, row.ConfigId, row.OrganizationId));
    }

    private sealed record KeyGrants(Guid Id, byte[] Version, string[] Permissions);

    private async Task<ApiCredential?> ReadMatchingAsync(IQueryable<ApiCredential> locked, KeyGrants candidate,
        CancellationToken ct)
    {
        // The live query still checks ownership, expiry and directory access. Skip transferring
        // and parsing the permissions JSON only for the exact version read under UPDLOCK.
        var row = await locked.Where(k => k.Id == candidate.Id && k.Version == candidate.Version)
            .Select(k => new ApiCredential
            {
                Id = k.Id, TenantId = k.TenantId, UserId = k.UserId, OrganizationId = k.OrganizationId,
                KeyHash = k.KeyHash, Start = k.Start, Name = k.Name, ConfigId = k.ConfigId, Metadata = k.Metadata,
                CreatedAt = k.CreatedAt, ExpiresAt = k.ExpiresAt, LastUsedAt = k.LastUsedAt, Enabled = k.Enabled,
                LastRefillAt = k.LastRefillAt, Remaining = k.Remaining, WindowStart = k.WindowStart,
                Requests = k.Requests, Version = k.Version, Permissions = null!
            }).SingleOrDefaultAsync(ct);
        if (row == null) return null;
        // Assign after projection so EF does not send cached grants back to SQL as a parameter.
        row.Permissions = candidate.Permissions;
        Keys.Attach(row);
        return row;
    }
}
