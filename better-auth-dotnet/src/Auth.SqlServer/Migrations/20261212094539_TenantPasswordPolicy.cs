using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class TenantPasswordPolicy : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "FailureLimit",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: false,
                defaultValue: 5);

            migrationBuilder.AddColumn<int>(
                name: "FailureWindowMinutes",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: false,
                defaultValue: 10);

            migrationBuilder.AddColumn<int>(
                name: "LockDurationMinutes",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: false,
                defaultValue: 15);

            migrationBuilder.AddColumn<int>(
                name: "PasswordLifetimeSeconds",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "FailureLimit",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "FailureWindowMinutes",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "LockDurationMinutes",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "PasswordLifetimeSeconds",
                schema: "auth",
                table: "Tenants");
        }
    }
}
