using System.Text.Json;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed class JwtKeyStore(AuthDb db) : IJwtKeyStore
{
    private IQueryable<JwtSigningKey> Keys => db.Set<JwtSigningKey>().AsNoTracking();

    private static StoredJwtKey Read(JwtSigningKey row) =>
        new(JsonSerializer.Deserialize<JwtPublicKey>(row.PublicJwk)!, row.CreatedAt, row.RotateAt,
            row.RetireAt, row.ProtectedPrivateKey);

    public async Task<StoredJwtKey?> FindAsync(string id, DateTimeOffset now, CancellationToken cancellation)
    {
        var row = await Keys.SingleOrDefaultAsync(k => k.Id == id && k.CreatedAt <= now && k.RetireAt > now, cancellation);
        return row == null ? null : Read(row);
    }

    public async Task<IReadOnlyList<JwtPublicKey>> ListAsync(DateTimeOffset now, CancellationToken cancellation)
    {
        var keys = await Keys.Where(k => k.CreatedAt <= now && k.RetireAt > now)
            .OrderByDescending(k => k.CreatedAt).ThenBy(k => k.Id)
            .Select(k => k.PublicJwk).ToListAsync(cancellation);
        return keys.Select(key => JsonSerializer.Deserialize<JwtPublicKey>(key)!).ToArray();
    }

    public async Task<StoredJwtKey> GetOrCreateAsync(string algorithm, DateTimeOffset now,
        Func<StoredJwtKey> create, CancellationToken cancellation)
    {
        var tenant = db.Current!.Id;
        var live = Keys.Where(k => k.Algorithm == algorithm && k.RotateAt > now)
            .OrderByDescending(k => k.CreatedAt);
        if (await live.FirstOrDefaultAsync(cancellation) is { } existing) return Read(existing);

        // Serialize first use and rotation across replicas, including the empty-key case.
        await using var transaction = await db.Database.BeginTransactionAsync(cancellation);
        await db.Tenants.FromSql($"SELECT * FROM [auth].[Tenants] WITH (UPDLOCK, ROWLOCK) WHERE [Id] = {tenant}")
            .AsNoTracking().SingleAsync(t => t.Active, cancellation);
        if (await live.FirstOrDefaultAsync(cancellation) is { } winner)
        {
            await transaction.CommitAsync(cancellation);
            return Read(winner);
        }
        var key = create();
        await db.Set<JwtSigningKey>().Where(k => k.RetireAt <= now).ExecuteDeleteAsync(cancellation);
        db.Add(new JwtSigningKey
        {
            TenantId = tenant, Id = key.PublicKey.Kid, Algorithm = algorithm,
            PublicJwk = JsonSerializer.Serialize(key.PublicKey), ProtectedPrivateKey = key.ProtectedPrivateKey,
            CreatedAt = key.CreatedAt, RotateAt = key.RotateAt, RetireAt = key.RetireAt
        });
        await db.SaveChangesAsync(cancellation);
        await transaction.CommitAsync(cancellation);
        return key;
    }
}
