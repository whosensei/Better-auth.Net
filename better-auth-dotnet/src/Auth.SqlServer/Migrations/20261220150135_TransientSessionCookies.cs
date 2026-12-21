using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class TransientSessionCookies : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "TransientCookie",
                schema: "auth",
                table: "Sessions",
                type: "bit",
                nullable: false,
                defaultValue: false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "TransientCookie",
                schema: "auth",
                table: "Sessions");
        }
    }
}
