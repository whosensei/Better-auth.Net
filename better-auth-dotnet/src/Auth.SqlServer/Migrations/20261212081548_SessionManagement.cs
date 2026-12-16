using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class SessionManagement : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "CreatedAt",
                schema: "auth",
                table: "Sessions",
                type: "datetimeoffset",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "Id",
                schema: "auth",
                table: "Sessions",
                type: "uniqueidentifier",
                nullable: false,
                defaultValueSql: "NEWID()");

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "LastSeenAt",
                schema: "auth",
                table: "Sessions",
                type: "datetimeoffset",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "RefreshTokenHash",
                schema: "auth",
                table: "Sessions",
                type: "varchar(64)",
                unicode: false,
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "UserAgent",
                schema: "auth",
                table: "Sessions",
                type: "nvarchar(512)",
                maxLength: 512,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_Sessions_TenantId_Id",
                schema: "auth",
                table: "Sessions",
                columns: new[] { "TenantId", "Id" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_Sessions_TenantId_RefreshTokenHash",
                schema: "auth",
                table: "Sessions",
                columns: new[] { "TenantId", "RefreshTokenHash" },
                unique: true,
                filter: "[RefreshTokenHash] IS NOT NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_Sessions_TenantId_Id",
                schema: "auth",
                table: "Sessions");

            migrationBuilder.DropIndex(
                name: "IX_Sessions_TenantId_RefreshTokenHash",
                schema: "auth",
                table: "Sessions");

            migrationBuilder.DropColumn(
                name: "CreatedAt",
                schema: "auth",
                table: "Sessions");

            migrationBuilder.DropColumn(
                name: "Id",
                schema: "auth",
                table: "Sessions");

            migrationBuilder.DropColumn(
                name: "LastSeenAt",
                schema: "auth",
                table: "Sessions");

            migrationBuilder.DropColumn(
                name: "RefreshTokenHash",
                schema: "auth",
                table: "Sessions");

            migrationBuilder.DropColumn(
                name: "UserAgent",
                schema: "auth",
                table: "Sessions");
        }
    }
}
