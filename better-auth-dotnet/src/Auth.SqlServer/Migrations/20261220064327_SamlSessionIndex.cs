using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class SamlSessionIndex : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "SamlIndexHash",
                schema: "auth",
                table: "TwoFactorStates",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "SamlIndexHash",
                schema: "auth",
                table: "Sessions",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "SamlIndexHash",
                schema: "auth",
                table: "TwoFactorStates");

            migrationBuilder.DropColumn(
                name: "SamlIndexHash",
                schema: "auth",
                table: "Sessions");
        }
    }
}
