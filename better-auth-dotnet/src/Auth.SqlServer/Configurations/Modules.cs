using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

public sealed partial class AuthDb
{
    private void ConfigureModules(ModelBuilder model)
    {
        var proof = model.Entity<EmailProof>();
        proof.ToTable("EmailProofs").HasKey(x => new { x.TenantId, x.Kind, x.Email });
        proof.HasQueryFilter(x => x.TenantId == TenantId);
        proof.HasOne<Tenant>().WithMany().HasForeignKey(x => x.TenantId);
        proof.Property(x => x.Email).HasMaxLength(254);
        proof.Property(x => x.Kind).HasMaxLength(32);
        proof.Property(x => x.Version).IsRowVersion();
        proof.HasIndex(x => new { x.TenantId, x.ExpiresAt });

        var key = model.Entity<ApiCredential>();
        key.ToTable("ApiKeys", t => t.HasCheckConstraint("CK_ApiKeys_Owner",
            "([UserId] IS NULL AND [OrganizationId] IS NOT NULL) OR ([UserId] IS NOT NULL AND [OrganizationId] IS NULL)")).HasKey(x => new { x.TenantId, x.Id });
        key.HasQueryFilter(x => x.TenantId == TenantId);
        key.Property(k => k.ConfigId).HasMaxLength(64).UseCollation("Latin1_General_100_BIN2").HasDefaultValue("default");
        key.HasOne<Tenant>().WithMany().HasForeignKey(k => k.TenantId).OnDelete(DeleteBehavior.Restrict);
        key.HasIndex(k => new { k.TenantId, k.OrganizationId, k.ConfigId });
        key.HasOne(x => x.User).WithMany().HasForeignKey(x => new { x.TenantId, x.UserId }).OnDelete(DeleteBehavior.Cascade);
        key.Property(x => x.Name).HasMaxLength(128);
        key.Property(x => x.Metadata).HasMaxLength(2048);
        key.Property(x => x.Start).HasMaxLength(40);
        key.Property(x => x.KeyHash).HasMaxLength(64).IsUnicode(false);
        key.Property(x => x.Version).IsRowVersion();
        key.HasIndex(x => new { x.TenantId, x.KeyHash }).IsUnique();
        key.HasIndex(x => new { x.TenantId, x.UserId, x.CreatedAt });

        var flow = model.Entity<FederationRequest>();
        flow.ToTable("FederationRequests").HasKey(x => new { x.TenantId, x.StateHash });
        flow.HasQueryFilter(x => x.TenantId == TenantId);
        flow.HasOne<Tenant>().WithMany().HasForeignKey(x => x.TenantId);
        flow.Property(x => x.StateHash).HasMaxLength(64).IsUnicode(false);
        flow.Property(x => x.ProviderHash).HasMaxLength(64).IsUnicode(false);
        flow.Property(x => x.Nonce).HasMaxLength(64).IsUnicode(false);
        flow.HasIndex(x => new { x.TenantId, x.ExpiresAt });

        var identity = model.Entity<FederationIdentity>();
        identity.ToTable("FederationIdentities").HasKey(x => new { x.TenantId, x.ProviderHash, x.SubjectHash });
        identity.HasQueryFilter(x => x.TenantId == TenantId);
        identity.HasOne(x => x.User).WithMany().HasForeignKey(x => new { x.TenantId, x.UserId }).OnDelete(DeleteBehavior.Cascade);
        identity.Property(x => x.ProviderHash).HasMaxLength(64).IsUnicode(false);
        identity.Property(x => x.SubjectHash).HasMaxLength(64).IsUnicode(false);
        identity.HasIndex(x => new { x.TenantId, x.ProviderHash, x.UserId }).IsUnique();
        ConfigureDirectory(model);
    }
}
