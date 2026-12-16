using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Auth.SqlServer;

internal sealed class TenantConfiguration : IEntityTypeConfiguration<Tenant>
{
    public void Configure(EntityTypeBuilder<Tenant> builder)
    {
        builder.Property(t => t.FailureLimit).HasDefaultValue(5);
        builder.Property(t => t.FailureWindowMinutes).HasDefaultValue(10);
        builder.Property(t => t.LockDurationMinutes).HasDefaultValue(15);
        builder.Property(t => t.Version).IsRowVersion();
        builder.Property(t => t.InvitationOnly).HasDefaultValue(false);
        builder.Property(t => t.Slug).HasMaxLength(63);
        builder.HasIndex(t => t.Slug).IsUnique();
    }
}
