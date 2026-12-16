using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Auth.SqlServer;

internal sealed class SecurityCounterConfiguration : IEntityTypeConfiguration<SecurityCounter>
{
    public void Configure(EntityTypeBuilder<SecurityCounter> builder)
    {
        builder.ToTable("SecurityCounters");
        builder.HasKey(row => new { row.Scope, row.Bucket });
        builder.Property(row => row.Scope).HasMaxLength(40).IsUnicode(false);
        builder.Property(row => row.Bucket).HasMaxLength(64).IsUnicode(false);
        builder.HasIndex(row => new { row.Scope, row.ExpiresAt });
    }
}
