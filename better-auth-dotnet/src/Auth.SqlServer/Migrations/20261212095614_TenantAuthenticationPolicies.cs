using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class TenantAuthenticationPolicies : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "AccessTokenMinutes",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "AllowRecoveryCodes",
                schema: "auth",
                table: "Tenants",
                type: "bit",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "CheckPwnedPasswords",
                schema: "auth",
                table: "Tenants",
                type: "bit",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "DeliveryLimit",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "MaximumSessionMinutes",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "RequestLimit",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "RequestWindowSeconds",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "SensitiveRequestLimit",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "SessionLifetimeMinutes",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "TrustedDeviceMinutes",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "AccessTokenMinutes",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "AllowRecoveryCodes",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "CheckPwnedPasswords",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "DeliveryLimit",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "MaximumSessionMinutes",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "RequestLimit",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "RequestWindowSeconds",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "SensitiveRequestLimit",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "SessionLifetimeMinutes",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "TrustedDeviceMinutes",
                schema: "auth",
                table: "Tenants");
        }
    }
}
