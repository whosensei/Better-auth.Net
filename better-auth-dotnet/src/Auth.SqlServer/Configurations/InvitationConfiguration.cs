using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Auth.SqlServer;

internal sealed class InvitationConfiguration : IEntityTypeConfiguration<Invitation>
{
    public void Configure(EntityTypeBuilder<Invitation> builder)
    {
        builder.HasKey(i => new { i.TenantId, i.Id });
        builder.HasOne<Tenant>().WithMany().HasForeignKey(i => i.TenantId).OnDelete(DeleteBehavior.Restrict);
        builder.HasOne<PlatformAdmin>().WithMany().HasForeignKey(i => i.AdminId).OnDelete(DeleteBehavior.Restrict);
        builder.Property(i => i.Email).HasMaxLength(254).UseCollation("Latin1_General_100_CI_AS");
        builder.Property(i => i.ExternalType).HasMaxLength(64);
        builder.Property(i => i.TokenHash).HasMaxLength(64).IsUnicode(false);
        builder.Property(i => i.Version).IsRowVersion();
        builder.HasIndex(i => new { i.TenantId, i.TokenHash }).IsUnique();
        builder.HasIndex(i => new { i.TenantId, i.Email }).IsUnique()
            .HasFilter("[AcceptedAt] IS NULL AND [RevokedAt] IS NULL");
    }
}
