using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Auth.SqlServer;

internal sealed class SessionConfiguration : IEntityTypeConfiguration<Session>
{
    public void Configure(EntityTypeBuilder<Session> builder)
    {
        builder.Property(s => s.PlatformSessionHash).HasMaxLength(64).IsUnicode(false);
        builder.HasIndex(s => new { s.TenantId, s.PlatformSessionHash }).IsUnique()
            .HasFilter("[PlatformSessionHash] IS NOT NULL");
        builder.Property(s => s.TokenHash).HasMaxLength(64).IsUnicode(false);
        builder.Property(s => s.Id).HasDefaultValueSql("NEWID()");
        builder.HasIndex(s => new { s.TenantId, s.Id }).IsUnique();
        builder.Property(s => s.UserAgent).HasMaxLength(512);
        builder.Property(s => s.TransientCookie).HasDefaultValue(false);
        builder.Property(s => s.RefreshTokenHash).HasMaxLength(64).IsUnicode(false);
        builder.HasIndex(s => new { s.TenantId, s.RefreshTokenHash }).IsUnique()
            .HasFilter("[RefreshTokenHash] IS NOT NULL");
        builder.Property(s => s.Directory).HasMaxLength(64).UseCollation("Latin1_General_100_BIN2");
        builder.Property(x => x.SamlIndexHash).HasMaxLength(64);
        builder.Property(s => s.SocialProvider).HasMaxLength(64);
        builder.HasKey(s => new { s.TenantId, s.TokenHash });
        builder.HasOne(s => s.User).WithMany().HasForeignKey(s => new { s.TenantId, s.UserId });
    }
}
