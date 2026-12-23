using Auth.Core.Caching;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

using Auth.Core.Credentials;

internal sealed class FederationStore(AuthDb db, IAuthReadCache? cache = null) : IFederationStore
{
    private static string Address(string hash, string provider) =>
        $"federation:{OpaqueToken.Hash(provider)}:{OpaqueToken.Hash(hash)}";

    private DbSet<FederationRequest> Requests => db.Set<FederationRequest>();
    public async Task BeginAsync(string hash, string provider, string nonce, DateTimeOffset now, TimeSpan lifetime, CancellationToken ct)
    {
        await Requests.Where(r => r.ExpiresAt <= now).ExecuteDeleteAsync(ct);
        Requests.Add(new() { TenantId = db.Current!.Id, StateHash = hash, ProviderHash = provider,
            Nonce = nonce, ExpiresAt = now.Add(lifetime) });
        await db.SaveChangesAsync(ct);
        if (cache?.CacheTemporaryState == true && db.Database.CurrentTransaction == null)
            await cache.WriteAsync(db.Current!.Id, Address(hash, provider), nonce, lifetime, ct);
    }

    public async Task<string?> ConsumeAsync(string hash, string provider, DateTimeOffset now, CancellationToken ct)
    {
        var query = Requests.Where(r => r.StateHash == hash && r.ProviderHash == provider && r.ExpiresAt > now);
        if (cache?.CacheTemporaryState == true &&
            await cache.ReadAsync<string>(db.Current!.Id, Address(hash, provider), ct) is { } cached)
            return await query.Where(r => r.Nonce == cached).ExecuteDeleteAsync(ct) == 1 ? cached : null;
        var nonce = await query.Select(r => r.Nonce).SingleOrDefaultAsync(ct);
        return nonce != null && await query.ExecuteDeleteAsync(ct) == 1 ? nonce : null;
    }

    public Task<Guid?> ResolveAsync(string provider, string subject, string? directory, CancellationToken ct)
    {
        if (directory != null)
            return db.ActiveAssignments.Where(u => u.Directory == directory && u.ExternalId == subject)
                .Select(u => (Guid?)u.UserId).SingleOrDefaultAsync(ct);
        var hash = OpaqueToken.Hash(subject);
        return db.Set<FederationIdentity>().Where(i => i.ProviderHash == provider && i.SubjectHash == hash)
            .Select(i => (Guid?)i.UserId).SingleOrDefaultAsync(ct);
    }

    public Task<Guid?> ResolveDirectoryAsync(string directory, string subject, string email, CancellationToken ct) =>
        db.ActiveAssignments.Where(u => u.Directory == directory && u.ExternalId == subject && u.Email == email)
            .Select(u => (Guid?)u.UserId).SingleOrDefaultAsync(ct);

    public Task<bool> HasBindingAsync(string provider, Guid owner, CancellationToken ct) =>
        db.Set<FederationIdentity>().AnyAsync(i => i.ProviderHash == provider && i.UserId == owner, ct);

    public Task<bool> CanBindAsync(string provider, Guid owner, CancellationToken ct) =>
        db.Users.AnyAsync(u => u.Id == owner && u.CreatedByPlatformAdminId != null &&
            !db.Set<DirectoryUser>().Any(d => d.UserId == u.Id) &&
            !db.Set<FederationIdentity>().Any(i => i.ProviderHash == provider && i.UserId == u.Id), ct);

    public void Bind(string provider, string subject, Guid owner) =>
        db.Set<FederationIdentity>().Add(new() { TenantId = db.Current!.Id, ProviderHash = provider,
            SubjectHash = OpaqueToken.Hash(subject), UserId = owner });
}
