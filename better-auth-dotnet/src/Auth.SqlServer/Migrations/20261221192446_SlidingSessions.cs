using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class SlidingSessions : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<System.DateTimeOffset>(
                name: "RefreshExpiresAt",
                schema: "auth",
                table: "Sessions",
                type: "datetimeoffset",
                nullable: true);

            migrationBuilder.Sql("UPDATE auth.Sessions SET RefreshExpiresAt = ExpiresAt WHERE RefreshTokenHash IS NOT NULL");

            migrationBuilder.AddColumn<int>(
                name: "RenewalIntervalMinutes",
                schema: "auth",
                table: "Tenants",
                type: "int",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "SlidingExpiration",
                schema: "auth",
                table: "Tenants",
                type: "bit",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(name: "RefreshExpiresAt", schema: "auth", table: "Sessions");

            migrationBuilder.DropColumn(
                name: "RenewalIntervalMinutes",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "SlidingExpiration",
                schema: "auth",
                table: "Tenants");
        }
    }
}
