using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class ManagedScimConnections : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "ScimConnections",
                schema: "auth",
                columns: table => new
                {
                    TenantId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Id = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false, collation: "Latin1_General_100_BIN2"),
                    RequestId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Name = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false),
                    Domain = table.Column<string>(type: "nvarchar(253)", maxLength: 253, nullable: false),
                    Created = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    Disabled = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    Completed = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ScimConnections", x => new { x.TenantId, x.Id });
                    table.CheckConstraint("CK_ScimConnections_Complete", "[Completed] IS NULL OR [Disabled] IS NOT NULL");
                    table.ForeignKey(
                        name: "FK_ScimConnections_Tenants_TenantId",
                        column: x => x.TenantId,
                        principalSchema: "auth",
                        principalTable: "Tenants",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "ScimConnectionEvents",
                schema: "auth",
                columns: table => new
                {
                    TenantId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Sequence = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    Directory = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false, collation: "Latin1_General_100_BIN2"),
                    Actor = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Credential = table.Column<Guid>(type: "uniqueidentifier", nullable: true),
                    Action = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
                    Created = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ScimConnectionEvents", x => new { x.TenantId, x.Sequence });
                    table.ForeignKey(
                        name: "FK_ScimConnectionEvents_ScimConnections_TenantId_Directory",
                        columns: x => new { x.TenantId, x.Directory },
                        principalSchema: "auth",
                        principalTable: "ScimConnections",
                        principalColumns: new[] { "TenantId", "Id" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "ScimCredentials",
                schema: "auth",
                columns: table => new
                {
                    TenantId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Directory = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false, collation: "Latin1_General_100_BIN2"),
                    Digest = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false, collation: "Latin1_General_100_BIN2"),
                    Scopes = table.Column<string>(type: "varchar(128)", unicode: false, maxLength: 128, nullable: false),
                    Created = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    Expires = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    Revoked = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    LastUsed = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ScimCredentials", x => new { x.TenantId, x.Id });
                    table.CheckConstraint("CK_ScimCredentials_Expiry", "[Expires] > [Created]");
                    table.ForeignKey(
                        name: "FK_ScimCredentials_ScimConnections_TenantId_Directory",
                        columns: x => new { x.TenantId, x.Directory },
                        principalSchema: "auth",
                        principalTable: "ScimConnections",
                        principalColumns: new[] { "TenantId", "Id" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_ScimConnectionEvents_TenantId_Directory_Sequence",
                schema: "auth",
                table: "ScimConnectionEvents",
                columns: new[] { "TenantId", "Directory", "Sequence" });

            migrationBuilder.CreateIndex(
                name: "IX_ScimConnections_TenantId_RequestId",
                schema: "auth",
                table: "ScimConnections",
                columns: new[] { "TenantId", "RequestId" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ScimCredentials_TenantId_Digest",
                schema: "auth",
                table: "ScimCredentials",
                columns: new[] { "TenantId", "Digest" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_ScimCredentials_TenantId_Directory_Expires",
                schema: "auth",
                table: "ScimCredentials",
                columns: new[] { "TenantId", "Directory", "Expires" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "ScimConnectionEvents",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "ScimCredentials",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "ScimConnections",
                schema: "auth");
        }
    }
}
