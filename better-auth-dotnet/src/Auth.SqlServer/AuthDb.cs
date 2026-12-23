using Auth.Core.Caching;
using Microsoft.EntityFrameworkCore;
using System.Runtime.CompilerServices;

[assembly: InternalsVisibleTo("Auth.AspNetCore")]
[assembly: InternalsVisibleTo("Auth.IntegrationTests")]

namespace Auth.SqlServer;

/// <summary>SQL Server authentication schema with one tenant per request scope.</summary>
public sealed partial class AuthDb(DbContextOptions<AuthDb> options, IAuthReadCache? cache = null) : DbContext(options)
{
    internal bool? UsernameRememberMe { get; set; }
    internal string? UsernameCallback { get; set; }
    internal string? SamlIndexHash { get; set; }
    internal DbSet<PlatformAdmin> PlatformAdmins => Set<PlatformAdmin>();
    internal DbSet<PlatformSession> PlatformSessions => Set<PlatformSession>();
    internal DbSet<TenantCreation> TenantCreations => Set<TenantCreation>();
    internal DbSet<Tenant> Tenants => Set<Tenant>();
    internal DbSet<SocialAccount> SocialAccounts => Set<SocialAccount>();
    internal DbSet<SocialRequest> SocialRequests => Set<SocialRequest>();
    internal DbSet<Invitation> Invitations => Set<Invitation>();
    internal DbSet<User> Users => Set<User>();
    internal DbSet<CredentialToken> CredentialTokens => Set<CredentialToken>();
    // Hold the update lock until the caller commits the proof or its failed attempt.
    internal Task<TwoFactorState?> LockChallengeAsync(string hash, CancellationToken cancellation) =>
        TwoFactorStates.FromSql($"""
            SELECT * FROM [auth].[TwoFactorStates] WITH (UPDLOCK, ROWLOCK)
            WHERE [TenantId] = {Current!.Id} AND [ChallengeHash] = {hash}
            """).Include(state => state.User).SingleOrDefaultAsync(cancellation);

    internal DbSet<TwoFactorState> TwoFactorStates => Set<TwoFactorState>();
    internal DbSet<GuestSession> GuestSessions => Set<GuestSession>();
    internal DbSet<Session> Sessions => Set<Session>();
    internal Tenant? Current { get; private set; }
    private Guid? TenantId => Current?.Id;

    internal async Task<bool> BindAsync(string slug, CancellationToken cancellation)
    {
        if (Current != null)
            return string.Equals(Current.Slug, slug, StringComparison.OrdinalIgnoreCase);
        if (cache?.CacheTenants == true && Database.CurrentTransaction == null)
            return await BindCachedAsync(slug, cache, cancellation);
        Current = await Tenants.AsNoTracking().SingleOrDefaultAsync(
            t => t.Slug == slug && t.Active, cancellation);
        await LoadProvidersAsync(cancellation);
        return Current != null;
    }

    // Only the platform route filter can select an inactive tenant for reactivation.
    internal async Task<bool> BindPlatformTargetAsync(string slug, CancellationToken cancellation)
    {
        if (Current != null) return false;
        Current = await Tenants.SingleOrDefaultAsync(t => t.Slug == slug, cancellation);
        await LoadProvidersAsync(cancellation);
        return Current != null;
    }

    private void ValidateWrites()
    {
        foreach (var entry in ChangeTracker.Entries<ITenantRow>())
        {
            if (entry.State != EntityState.Unchanged && entry.Entity.TenantId != TenantId)
                throw new InvalidOperationException("Invalid tenant for write.");
        }
    }

    /// <inheritdoc/>
    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        ValidateWrites();
        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    /// <inheritdoc/>
    public override Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        ValidateWrites();
        return base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
    }

    /// <inheritdoc/>
    protected override void OnModelCreating(ModelBuilder model)
    {
        model.HasDefaultSchema("auth");
        ConfigureModules(model);
        ConfigureProviders(model);
        model.ApplyConfigurationsFromAssembly(typeof(AuthDb).Assembly);
        model.Entity<SocialAccount>().HasQueryFilter(account => account.TenantId == TenantId);
        model.Entity<SocialRequest>().HasQueryFilter(request => request.TenantId == TenantId);
        model.Entity<SecurityCounter>().HasQueryFilter(row => row.Scope == SecurityScope);
        model.Entity<Invitation>().HasQueryFilter(invite => invite.TenantId == TenantId);
        model.Entity<User>().HasQueryFilter(user => user.TenantId == TenantId);
        model.Entity<CredentialToken>().HasQueryFilter(token => token.TenantId == TenantId);
        model.Entity<TwoFactorState>().HasQueryFilter(state => state.TenantId == TenantId);
        model.Entity<GuestSession>().HasQueryFilter(session => session.TenantId == TenantId);
        model.Entity<JwtSigningKey>().HasQueryFilter(key => key.TenantId == TenantId);
        model.Entity<Session>().HasQueryFilter(session => session.TenantId == TenantId);
    }
}
