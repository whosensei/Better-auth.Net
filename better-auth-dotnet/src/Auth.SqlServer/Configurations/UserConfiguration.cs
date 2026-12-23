using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Auth.SqlServer;

internal sealed class UserConfiguration : IEntityTypeConfiguration<User>
{
    public void Configure(EntityTypeBuilder<User> builder)
    {
        // A read-cache stamp only. Keep the existing write concurrency checks.
        builder.Property(u => u.ProfileVersion).HasColumnType("rowversion").ValueGeneratedOnAddOrUpdate();
        builder.Property(u => u.CredentialVersion).IsConcurrencyToken();
        builder.HasKey(u => new { u.TenantId, u.Id });
        builder.HasOne<Tenant>().WithMany().HasForeignKey(u => u.TenantId).OnDelete(DeleteBehavior.Restrict);
        builder.HasOne<PlatformAdmin>().WithMany().HasForeignKey(u => u.CreatedByPlatformAdminId)
            .OnDelete(DeleteBehavior.Restrict);
        builder.Property(u => u.Email).HasMaxLength(254).UseCollation("Latin1_General_100_CI_AS");
        builder.Property(u => u.SuspensionReason).HasMaxLength(500);
        builder.Property(u => u.Username).HasMaxLength(256).UseCollation("Latin1_General_100_BIN2").IsConcurrencyToken();
        builder.Property(u => u.DisplayUsername).HasMaxLength(256);
        builder.HasIndex(u => new { u.TenantId, u.Username }).IsUnique().HasFilter("[Username] IS NOT NULL");
        builder.Property(u => u.PhoneNumber).HasMaxLength(16);
        builder.HasIndex(u => new { u.TenantId, u.PhoneNumber }).IsUnique().HasFilter("[PhoneNumber] IS NOT NULL");
        builder.Property(u => u.Image).HasMaxLength(2048);
        builder.Property(u => u.Name).HasMaxLength(200);
        builder.Property(u => u.ExternalType).HasMaxLength(64);
        builder.HasIndex(u => new { u.TenantId, u.Email }).IsUnique();
    }
}
