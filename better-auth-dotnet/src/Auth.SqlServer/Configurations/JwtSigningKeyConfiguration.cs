using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Auth.SqlServer;

internal sealed class JwtSigningKeyConfiguration : IEntityTypeConfiguration<JwtSigningKey>
{
    public void Configure(EntityTypeBuilder<JwtSigningKey> builder)
    {
        builder.ToTable("JwtSigningKeys");
        builder.HasKey(k => new { k.TenantId, k.Id });
        builder.Property(k => k.Id).HasMaxLength(64).IsUnicode(false);
        builder.Property(k => k.Algorithm).HasMaxLength(16).IsUnicode(false);
        builder.HasIndex(k => new { k.TenantId, k.Algorithm, k.RotateAt });
        builder.HasOne<Tenant>().WithMany().HasForeignKey(k => k.TenantId);
    }
}
