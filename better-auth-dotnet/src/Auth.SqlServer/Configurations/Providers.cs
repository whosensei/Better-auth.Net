using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

public sealed partial class AuthDb
{
    internal IReadOnlyList<StoredProvider> Providers { get; private set; } = [];

    private async Task LoadProvidersAsync(CancellationToken ct)
    {
        if (Current != null)
            Providers = await Set<ProviderRow>().AsNoTracking().Select(p =>
                new StoredProvider(p.Id, p.Domain, p.ProtectedSettings, p.Challenge, p.Deadline, p.Verified)).ToArrayAsync(ct);
    }

    private void ConfigureProviders(ModelBuilder model)
    {
        var provider = model.Entity<ProviderRow>();
        provider.ToTable("SsoProviders").HasKey(p => new { p.TenantId, p.Id });
        provider.HasOne<Tenant>().WithMany().HasForeignKey(p => p.TenantId);
        provider.HasQueryFilter(p => p.TenantId == TenantId);
        provider.Property(p => p.Id).HasMaxLength(44);
        provider.Property(p => p.Domain).HasMaxLength(253);
        provider.Property(p => p.Challenge).HasMaxLength(64).IsUnicode(false);
        provider.HasIndex(p => new { p.TenantId, p.Domain });
        var replay = model.Entity<SamlReplay>();
        replay.ToTable("SamlReplays").HasKey(r => new { r.TenantId, r.Digest });
        replay.HasOne<Tenant>().WithMany().HasForeignKey(r => r.TenantId);
        replay.HasQueryFilter(r => r.TenantId == TenantId);
        replay.Property(r => r.Digest).HasMaxLength(64).IsUnicode(false);
        replay.HasIndex(r => new { r.TenantId, r.Expires });
    }
}
