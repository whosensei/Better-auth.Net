using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class DirectoryLifecycle : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_ScimUsers_TenantId_UserId",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.AddColumn<string>(
                name: "Directory",
                schema: "auth",
                table: "Sessions",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: true,
                collation: "Latin1_General_100_BIN2");

            migrationBuilder.AddColumn<bool>(
                name: "CreatedAccount",
                schema: "auth",
                table: "ScimUsers",
                type: "bit",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "Deleted",
                schema: "auth",
                table: "ScimUsers",
                type: "bit",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "DisplayName",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(200)",
                maxLength: 200,
                nullable: false,
                defaultValue: "");

            migrationBuilder.AddColumn<string>(
                name: "Email",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(254)",
                maxLength: 254,
                nullable: false,
                defaultValue: "",
                collation: "Latin1_General_100_CI_AS");

            migrationBuilder.AddColumn<bool>(
                name: "ManagesProfile",
                schema: "auth",
                table: "ScimUsers",
                type: "bit",
                nullable: false,
                defaultValue: false);

            // Existing assignments were exclusive. Preserve their profile and session attribution.
            migrationBuilder.Sql("""
                EXEC(N'UPDATE d SET Email = u.Email, DisplayName = u.Name,
                    CreatedAccount = CASE WHEN u.CreatedByPlatformAdminId IS NULL THEN 1 ELSE 0 END,
                    ManagesProfile = CASE WHEN u.CreatedByPlatformAdminId IS NULL THEN 1 ELSE 0 END
                FROM auth.ScimUsers d JOIN auth.Users u ON u.TenantId=d.TenantId AND u.Id=d.UserId;
                UPDATE s SET Directory = d.Directory
                FROM auth.Sessions s JOIN auth.ScimUsers d ON d.TenantId=s.TenantId AND d.UserId=s.UserId
                WHERE s.SocialProvider IS NOT NULL;');
                """);

            migrationBuilder.CreateIndex(
                name: "IX_ScimUsers_TenantId_Directory_Email",
                schema: "auth",
                table: "ScimUsers",
                columns: new[] { "TenantId", "Directory", "Email" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ScimUsers_TenantId_UserId",
                schema: "auth",
                table: "ScimUsers",
                columns: new[] { "TenantId", "UserId" },
                unique: true,
                filter: "[ManagesProfile] = 1");

            migrationBuilder.AddCheckConstraint(
                name: "CK_ScimUsers_DeletedInactive",
                schema: "auth",
                table: "ScimUsers",
                sql: "[Deleted] = 0 OR [Active] = 0");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_ScimUsers_TenantId_Directory_Email",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropIndex(
                name: "IX_ScimUsers_TenantId_UserId",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropCheckConstraint(
                name: "CK_ScimUsers_DeletedInactive",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "Directory",
                schema: "auth",
                table: "Sessions");

            migrationBuilder.DropColumn(
                name: "CreatedAccount",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "Deleted",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "DisplayName",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "Email",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "ManagesProfile",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.CreateIndex(
                name: "IX_ScimUsers_TenantId_UserId",
                schema: "auth",
                table: "ScimUsers",
                columns: new[] { "TenantId", "UserId" },
                unique: true);
        }
    }
}
