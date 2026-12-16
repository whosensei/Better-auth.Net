using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Auth.SqlServer;

internal sealed class CredentialTokenConfiguration : IEntityTypeConfiguration<CredentialToken>
{
    public void Configure(EntityTypeBuilder<CredentialToken> builder)
    {
        builder.HasKey(t => new { t.TenantId, t.UserId, t.Purpose });
        builder.HasOne(t => t.User).WithMany().HasForeignKey(t => new { t.TenantId, t.UserId });
        builder.Property(t => t.TokenHash).HasMaxLength(64).IsUnicode(false).IsConcurrencyToken();
        builder.Property(t => t.Recipient).HasMaxLength(254);
        builder.HasIndex(t => new { t.TenantId, t.TokenHash }).IsUnique();
    }
}
