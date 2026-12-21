using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class Usernames : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "DisplayUsername",
                schema: "auth",
                table: "Users",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Username",
                schema: "auth",
                table: "Users",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true,
                collation: "Latin1_General_100_BIN2");

            migrationBuilder.AddColumn<string>(
                name: "UsernameCallback",
                schema: "auth",
                table: "TwoFactorStates",
                type: "nvarchar(2048)",
                maxLength: 2048,
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "UsernameRememberMe",
                schema: "auth",
                table: "TwoFactorStates",
                type: "bit",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_Users_TenantId_Username",
                schema: "auth",
                table: "Users",
                columns: new[] { "TenantId", "Username" },
                unique: true,
                filter: "[Username] IS NOT NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_Users_TenantId_Username",
                schema: "auth",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "DisplayUsername",
                schema: "auth",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "Username",
                schema: "auth",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "UsernameCallback",
                schema: "auth",
                table: "TwoFactorStates");

            migrationBuilder.DropColumn(
                name: "UsernameRememberMe",
                schema: "auth",
                table: "TwoFactorStates");
        }
    }
}
