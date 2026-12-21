using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Auth.SqlServer;

internal sealed class SocialRequestConfiguration : IEntityTypeConfiguration<SocialRequest>
{
    public void Configure(EntityTypeBuilder<SocialRequest> builder)
    {
        builder.Property(x => x.InvitationHash).HasMaxLength(64).IsUnicode(false);
        builder.HasKey(x => new { x.TenantId, x.StateHash });
        builder.HasOne<Tenant>().WithMany().HasForeignKey(x => x.TenantId);
        builder.HasIndex(x => new { x.TenantId, x.ExpiresAt });
        builder.Property(x => x.StateHash).HasMaxLength(64).IsUnicode(false);
        builder.Property(x => x.ConfigurationHash).HasMaxLength(64);
        builder.Property(x => x.Nonce).HasMaxLength(64);
        builder.Property(x => x.Email).HasMaxLength(254);
        builder.Property(x => x.Name).HasMaxLength(200);
        builder.Property(x => x.Provider).HasMaxLength(64);
        builder.Property(x => x.SubjectHash).HasMaxLength(64).IsUnicode(false);
    }
}
