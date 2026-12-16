using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class EnterpriseLifecycle : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "CostCenter",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Department",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Division",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "EmployeeNumber",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "FamilyName",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "GivenName",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Locale",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "Manager",
                schema: "auth",
                table: "ScimUsers",
                type: "uniqueidentifier",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Organization",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "PreferredLanguage",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Timezone",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Title",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "UserType",
                schema: "auth",
                table: "ScimUsers",
                type: "nvarchar(256)",
                maxLength: 256,
                nullable: true);

            migrationBuilder.AlterColumn<Guid>(
                name: "UserId",
                schema: "auth",
                table: "ApiKeys",
                type: "uniqueidentifier",
                nullable: true,
                oldClrType: typeof(Guid),
                oldType: "uniqueidentifier");

            migrationBuilder.AddColumn<string>(
                name: "ConfigId",
                schema: "auth",
                table: "ApiKeys",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: false,
                defaultValue: "default",
                collation: "Latin1_General_100_BIN2");

            migrationBuilder.AddColumn<Guid>(
                name: "OrganizationId",
                schema: "auth",
                table: "ApiKeys",
                type: "uniqueidentifier",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "SamlReplays",
                schema: "auth",
                columns: table => new
                {
                    TenantId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Digest = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false),
                    Expires = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SamlReplays", x => new { x.TenantId, x.Digest });
                    table.ForeignKey(
                        name: "FK_SamlReplays_Tenants_TenantId",
                        column: x => x.TenantId,
                        principalSchema: "auth",
                        principalTable: "Tenants",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "SsoProviders",
                schema: "auth",
                columns: table => new
                {
                    TenantId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Id = table.Column<string>(type: "nvarchar(44)", maxLength: 44, nullable: false),
                    Domain = table.Column<string>(type: "nvarchar(253)", maxLength: 253, nullable: false),
                    ProtectedSettings = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Challenge = table.Column<string>(type: "varchar(64)", unicode: false, maxLength: 64, nullable: false),
                    Deadline = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    Verified = table.Column<bool>(type: "bit", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SsoProviders", x => new { x.TenantId, x.Id });
                    table.ForeignKey(
                        name: "FK_SsoProviders_Tenants_TenantId",
                        column: x => x.TenantId,
                        principalSchema: "auth",
                        principalTable: "Tenants",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_ScimUsers_TenantId_Directory_Manager",
                schema: "auth",
                table: "ScimUsers",
                columns: new[] { "TenantId", "Directory", "Manager" });

            migrationBuilder.CreateIndex(
                name: "IX_ApiKeys_TenantId_OrganizationId_ConfigId",
                schema: "auth",
                table: "ApiKeys",
                columns: new[] { "TenantId", "OrganizationId", "ConfigId" });

            migrationBuilder.AddCheckConstraint(
                name: "CK_ApiKeys_Owner",
                schema: "auth",
                table: "ApiKeys",
                sql: "([UserId] IS NULL AND [OrganizationId] IS NOT NULL) OR ([UserId] IS NOT NULL AND [OrganizationId] IS NULL)");

            migrationBuilder.CreateIndex(
                name: "IX_SamlReplays_TenantId_Expires",
                schema: "auth",
                table: "SamlReplays",
                columns: new[] { "TenantId", "Expires" });

            migrationBuilder.CreateIndex(
                name: "IX_SsoProviders_TenantId_Domain",
                schema: "auth",
                table: "SsoProviders",
                columns: new[] { "TenantId", "Domain" });

            migrationBuilder.AddForeignKey(
                name: "FK_ApiKeys_Tenants_TenantId",
                schema: "auth",
                table: "ApiKeys",
                column: "TenantId",
                principalSchema: "auth",
                principalTable: "Tenants",
                principalColumn: "Id",
                onDelete: ReferentialAction.Restrict);

            migrationBuilder.AddForeignKey(
                name: "FK_ScimUsers_ScimUsers_TenantId_Directory_Manager",
                schema: "auth",
                table: "ScimUsers",
                columns: new[] { "TenantId", "Directory", "Manager" },
                principalSchema: "auth",
                principalTable: "ScimUsers",
                principalColumns: new[] { "TenantId", "Directory", "UserId" },
                onDelete: ReferentialAction.Restrict);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_ApiKeys_Tenants_TenantId",
                schema: "auth",
                table: "ApiKeys");

            migrationBuilder.DropForeignKey(
                name: "FK_ScimUsers_ScimUsers_TenantId_Directory_Manager",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropTable(
                name: "SamlReplays",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "SsoProviders",
                schema: "auth");

            migrationBuilder.DropIndex(
                name: "IX_ScimUsers_TenantId_Directory_Manager",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropIndex(
                name: "IX_ApiKeys_TenantId_OrganizationId_ConfigId",
                schema: "auth",
                table: "ApiKeys");

            migrationBuilder.DropCheckConstraint(
                name: "CK_ApiKeys_Owner",
                schema: "auth",
                table: "ApiKeys");

            migrationBuilder.DropColumn(
                name: "CostCenter",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "Department",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "Division",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "EmployeeNumber",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "FamilyName",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "GivenName",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "Locale",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "Manager",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "Organization",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "PreferredLanguage",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "Timezone",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "Title",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "UserType",
                schema: "auth",
                table: "ScimUsers");

            migrationBuilder.DropColumn(
                name: "ConfigId",
                schema: "auth",
                table: "ApiKeys");

            migrationBuilder.DropColumn(
                name: "OrganizationId",
                schema: "auth",
                table: "ApiKeys");

            migrationBuilder.AlterColumn<Guid>(
                name: "UserId",
                schema: "auth",
                table: "ApiKeys",
                type: "uniqueidentifier",
                nullable: false,
                defaultValue: new Guid("00000000-0000-0000-0000-000000000000"),
                oldClrType: typeof(Guid),
                oldType: "uniqueidentifier",
                oldNullable: true);
        }
    }
}
