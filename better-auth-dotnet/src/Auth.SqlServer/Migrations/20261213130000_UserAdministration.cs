using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Auth.SqlServer.Migrations;

/// <summary>Time-bounded user suspension and delegated sessions.</summary>
[DbContext(typeof(AuthDb))]
[Migration("20261213130000_UserAdministration")]
public sealed class UserAdministration : Migration
{
    /// <inheritdoc/>
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTimeOffset>("SuspendedUntil", "Users", schema: "auth", nullable: true);
        migrationBuilder.AddColumn<string>("SuspensionReason", "Users", schema: "auth", maxLength: 500, nullable: true);
        migrationBuilder.Sql("UPDATE auth.Users SET SuspendedUntil = '9999-12-31T23:59:59.9999999+00:00' WHERE Suspended = 1");
        migrationBuilder.DropColumn("Suspended", "Users", "auth");
        migrationBuilder.AddColumn<Guid>("ImpersonatedBy", "Sessions", schema: "auth", nullable: true);
        migrationBuilder.AddColumn<string>("PlatformSessionHash", "Sessions", schema: "auth", unicode: false, maxLength: 64, nullable: true);
        migrationBuilder.CreateIndex("IX_Sessions_TenantId_PlatformSessionHash", "Sessions",
            new[] { "TenantId", "PlatformSessionHash" }, schema: "auth", unique: true, filter: "[PlatformSessionHash] IS NOT NULL");
    }

    /// <inheritdoc/>
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex("IX_Sessions_TenantId_PlatformSessionHash", "Sessions", "auth");
        migrationBuilder.DropColumn("PlatformSessionHash", "Sessions", "auth");
        migrationBuilder.DropColumn("ImpersonatedBy", "Sessions", "auth");
        migrationBuilder.AddColumn<bool>("Suspended", "Users", schema: "auth", defaultValue: false);
        migrationBuilder.Sql("UPDATE auth.Users SET Suspended = 1 WHERE SuspendedUntil > SYSUTCDATETIME()");
        migrationBuilder.DropColumn("SuspendedUntil", "Users", "auth");
        migrationBuilder.DropColumn("SuspensionReason", "Users", "auth");
    }
}
