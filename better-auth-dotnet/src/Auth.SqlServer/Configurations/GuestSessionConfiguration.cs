using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Auth.SqlServer;

internal sealed class GuestSessionConfiguration : IEntityTypeConfiguration<GuestSession>
{
    public void Configure(EntityTypeBuilder<GuestSession> builder)
    {
        builder.HasKey(s => new { s.TenantId, s.TokenHash });
        builder.Property(s => s.TokenHash).HasMaxLength(64).IsUnicode(false);
        builder.HasIndex(s => new { s.TenantId, s.ExpiresAt });
        builder.HasOne<Tenant>().WithMany().HasForeignKey(s => s.TenantId);
    }
}
