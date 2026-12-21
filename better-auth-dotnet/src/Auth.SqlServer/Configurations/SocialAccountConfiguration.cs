using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Auth.SqlServer;

internal sealed class SocialAccountConfiguration : IEntityTypeConfiguration<SocialAccount>
{
    public void Configure(EntityTypeBuilder<SocialAccount> builder)
    {
        builder.Property(x => x.ProtectedGrant).IsConcurrencyToken();
        builder.Property(x => x.AccountId).HasDefaultValueSql("NEWID()");
        builder.HasIndex(x => new { x.TenantId, x.AccountId }).IsUnique();
        builder.HasKey(x => new { x.TenantId, x.Provider, x.SubjectHash });
        builder.HasIndex(x => new { x.TenantId, x.UserId, x.Provider }).IsUnique();
        builder.HasOne(x => x.User).WithMany().HasForeignKey(x => new { x.TenantId, x.UserId });
        builder.Property(x => x.Provider).HasMaxLength(64);
        builder.Property(x => x.SubjectHash).HasMaxLength(64).IsUnicode(false);
    }
}
