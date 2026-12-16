using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class PlatformProvisioning : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "PlatformAdmins",
                schema: "auth",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Email = table.Column<string>(type: "nvarchar(254)", maxLength: 254, nullable: false),
                    PasswordHash = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_PlatformAdmins", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "PlatformSessions",
                schema: "auth",
                columns: table => new
                {
                    TokenHash = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false),
                    AdminId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_PlatformSessions", x => x.TokenHash);
                    table.ForeignKey(
                        name: "FK_PlatformSessions_PlatformAdmins_AdminId",
                        column: x => x.AdminId,
                        principalSchema: "auth",
                        principalTable: "PlatformAdmins",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "TenantCreations",
                schema: "auth",
                columns: table => new
                {
                    TenantId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    AdminId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_TenantCreations", x => x.TenantId);
                    table.ForeignKey(
                        name: "FK_TenantCreations_PlatformAdmins_AdminId",
                        column: x => x.AdminId,
                        principalSchema: "auth",
                        principalTable: "PlatformAdmins",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_TenantCreations_Tenants_TenantId",
                        column: x => x.TenantId,
                        principalSchema: "auth",
                        principalTable: "Tenants",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_PlatformAdmins_Email",
                schema: "auth",
                table: "PlatformAdmins",
                column: "Email",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_PlatformSessions_AdminId",
                schema: "auth",
                table: "PlatformSessions",
                column: "AdminId");

            migrationBuilder.CreateIndex(
                name: "IX_TenantCreations_AdminId",
                schema: "auth",
                table: "TenantCreations",
                column: "AdminId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "PlatformSessions",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "TenantCreations",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "PlatformAdmins",
                schema: "auth");
        }
    }
}
