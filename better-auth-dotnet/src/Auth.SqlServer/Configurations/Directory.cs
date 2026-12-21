using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

public sealed partial class AuthDb
{
    private void ConfigureDirectory(ModelBuilder model)
    {
        ConfigureScimConnections(model);
        const string ordinal = "Latin1_General_100_BIN2";
        var user = model.Entity<DirectoryUser>();
        user.ToTable("ScimUsers").HasKey(x => new { x.TenantId, x.Directory, x.UserId });
        user.HasQueryFilter(x => x.TenantId == TenantId);
        user.HasOne(x => x.User).WithMany().HasForeignKey(x => new { x.TenantId, x.UserId });
        user.HasIndex(x => new { x.TenantId, x.UserId }).IsUnique().HasFilter("[ManagesProfile] = 1");
        user.Property(x => x.Email).HasMaxLength(254).UseCollation("Latin1_General_100_CI_AS");
        user.Property(x => x.DisplayName).HasMaxLength(200);
        user.HasIndex(x => new { x.TenantId, x.Directory, x.Email }).IsUnique();
        user.ToTable(t => t.HasCheckConstraint("CK_ScimUsers_DeletedInactive", "[Deleted] = 0 OR [Active] = 0"));
        user.Property(x => x.Directory).HasMaxLength(64).UseCollation(ordinal);
        user.Property(x => x.ExternalId).HasMaxLength(256).UseCollation(ordinal);
        user.HasIndex(x => new { x.TenantId, x.Directory, x.ExternalId }).IsUnique().HasFilter("[ExternalId] IS NOT NULL");
        user.Property(x => x.EmployeeNumber).HasMaxLength(256);
        user.Property(x => x.CostCenter).HasMaxLength(256);
        user.Property(x => x.Organization).HasMaxLength(256);
        user.Property(x => x.Division).HasMaxLength(256);
        user.Property(x => x.Department).HasMaxLength(256);
        user.Property(x => x.GivenName).HasMaxLength(256);
        user.Property(x => x.FamilyName).HasMaxLength(256);
        user.Property(x => x.Title).HasMaxLength(256);
        user.Property(x => x.UserType).HasMaxLength(256);
        user.Property(x => x.Locale).HasMaxLength(256);
        user.Property(x => x.PreferredLanguage).HasMaxLength(256);
        user.Property(x => x.Timezone).HasMaxLength(256);
        user.HasOne<DirectoryUser>().WithMany().HasForeignKey(x => new { x.TenantId, x.Directory, x.Manager })
            .OnDelete(DeleteBehavior.Restrict);
        user.Property(x => x.Version).IsRowVersion();

        var group = model.Entity<DirectoryGroup>();
        group.ToTable("ScimGroups").HasKey(x => new { x.TenantId, x.Directory, x.Id });
        group.HasQueryFilter(x => x.TenantId == TenantId);
        group.HasOne<Tenant>().WithMany().HasForeignKey(x => x.TenantId).OnDelete(DeleteBehavior.Restrict);
        group.Property(x => x.Directory).HasMaxLength(64).UseCollation(ordinal);
        group.Property(x => x.DisplayName).HasMaxLength(200);
        group.Property(x => x.ExternalId).HasMaxLength(256).UseCollation(ordinal);
        group.HasIndex(x => new { x.TenantId, x.Directory, x.DisplayName }).IsUnique();
        group.HasIndex(x => new { x.TenantId, x.Directory, x.ExternalId }).IsUnique().HasFilter("[ExternalId] IS NOT NULL");
        group.Property(x => x.Version).IsRowVersion();

        var member = model.Entity<DirectoryMember>();
        member.ToTable("ScimMembers").HasKey(x => new { x.TenantId, x.Directory, x.GroupId, x.UserId });
        member.HasQueryFilter(x => x.TenantId == TenantId);
        member.Property(x => x.Directory).HasMaxLength(64).UseCollation(ordinal);
        member.HasOne<DirectoryGroup>().WithMany().HasForeignKey(x => new { x.TenantId, x.Directory, x.GroupId });
        member.HasOne<DirectoryUser>().WithMany().HasForeignKey(x => new { x.TenantId, x.Directory, x.UserId });
    }
}
