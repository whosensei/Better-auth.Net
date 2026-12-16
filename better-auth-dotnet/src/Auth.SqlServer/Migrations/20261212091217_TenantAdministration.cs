using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class TenantAdministration : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "Suspended",
                schema: "auth",
                table: "Users",
                type: "bit",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "AllowEmailOtp",
                schema: "auth",
                table: "Tenants",
                type: "bit",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "AllowTotp",
                schema: "auth",
                table: "Tenants",
                type: "bit",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "GoogleEnabled",
                schema: "auth",
                table: "Tenants",
                type: "bit",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "InvitationOnly",
                schema: "auth",
                table: "Tenants",
                type: "bit",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<bool>(
                name: "MicrosoftEnabled",
                schema: "auth",
                table: "Tenants",
                type: "bit",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "RequireMfa",
                schema: "auth",
                table: "Tenants",
                type: "bit",
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "Version",
                schema: "auth",
                table: "Tenants",
                type: "rowversion",
                rowVersion: true,
                nullable: false,
                defaultValue: new byte[0]);

            migrationBuilder.AddColumn<string>(
                name: "InvitationHash",
                schema: "auth",
                table: "SocialRequests",
                type: "varchar(64)",
                unicode: false,
                maxLength: 64,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "Invitations",
                schema: "auth",
                columns: table => new
                {
                    TenantId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    AdminId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Email = table.Column<string>(type: "nvarchar(254)", maxLength: 254, nullable: false, collation: "Latin1_General_100_CI_AS"),
                    ExternalType = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    TokenHash = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    AcceptedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    RevokedAt = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    Version = table.Column<byte[]>(type: "rowversion", rowVersion: true, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Invitations", x => new { x.TenantId, x.Id });
                    table.ForeignKey(
                        name: "FK_Invitations_PlatformAdmins_AdminId",
                        column: x => x.AdminId,
                        principalSchema: "auth",
                        principalTable: "PlatformAdmins",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_Invitations_Tenants_TenantId",
                        column: x => x.TenantId,
                        principalSchema: "auth",
                        principalTable: "Tenants",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_Invitations_AdminId",
                schema: "auth",
                table: "Invitations",
                column: "AdminId");

            migrationBuilder.CreateIndex(
                name: "IX_Invitations_TenantId_Email",
                schema: "auth",
                table: "Invitations",
                columns: new[] { "TenantId", "Email" },
                unique: true,
                filter: "[AcceptedAt] IS NULL AND [RevokedAt] IS NULL");

            migrationBuilder.CreateIndex(
                name: "IX_Invitations_TenantId_TokenHash",
                schema: "auth",
                table: "Invitations",
                columns: new[] { "TenantId", "TokenHash" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "Invitations",
                schema: "auth");

            migrationBuilder.DropColumn(
                name: "Suspended",
                schema: "auth",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "AllowEmailOtp",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "AllowTotp",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "GoogleEnabled",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "InvitationOnly",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "MicrosoftEnabled",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "RequireMfa",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "Version",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.DropColumn(
                name: "InvitationHash",
                schema: "auth",
                table: "SocialRequests");
        }
    }
}
