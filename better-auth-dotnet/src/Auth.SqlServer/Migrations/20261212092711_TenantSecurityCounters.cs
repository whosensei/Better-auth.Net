using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class TenantSecurityCounters : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "SecurityCounters",
                schema: "auth",
                columns: table => new
                {
                    Scope = table.Column<string>(type: "varchar(40)", unicode: false, maxLength: 40, nullable: false),
                    Bucket = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false),
                    Attempts = table.Column<int>(type: "int", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    Generation = table.Column<Guid>(type: "uniqueidentifier", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SecurityCounters", x => new { x.Scope, x.Bucket });
                });

            migrationBuilder.CreateIndex(
                name: "IX_SecurityCounters_Scope_ExpiresAt",
                schema: "auth",
                table: "SecurityCounters",
                columns: new[] { "Scope", "ExpiresAt" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "SecurityCounters",
                schema: "auth");
        }
    }
}
