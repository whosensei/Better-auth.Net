using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Auth.SqlServer;

internal sealed class TenantCreationConfiguration : IEntityTypeConfiguration<TenantCreation>
{
    public void Configure(EntityTypeBuilder<TenantCreation> builder)
    {
        builder.HasKey(c => c.TenantId);
        builder.HasOne<Tenant>().WithMany().HasForeignKey(c => c.TenantId).OnDelete(DeleteBehavior.Restrict);
        builder.HasOne<PlatformAdmin>().WithMany().HasForeignKey(c => c.AdminId).OnDelete(DeleteBehavior.Restrict);
    }
}
