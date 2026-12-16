using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class OrgUserCreator : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "CreatedByPlatformAdminId",
                schema: "auth",
                table: "Users",
                type: "uniqueidentifier",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_Users_CreatedByPlatformAdminId",
                schema: "auth",
                table: "Users",
                column: "CreatedByPlatformAdminId");

            migrationBuilder.AddForeignKey(
                name: "FK_Users_PlatformAdmins_CreatedByPlatformAdminId",
                schema: "auth",
                table: "Users",
                column: "CreatedByPlatformAdminId",
                principalSchema: "auth",
                principalTable: "PlatformAdmins",
                principalColumn: "Id",
                onDelete: ReferentialAction.Restrict);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropForeignKey(
                name: "FK_Users_PlatformAdmins_CreatedByPlatformAdminId",
                schema: "auth",
                table: "Users");

            migrationBuilder.DropIndex(
                name: "IX_Users_CreatedByPlatformAdminId",
                schema: "auth",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "CreatedByPlatformAdminId",
                schema: "auth",
                table: "Users");
        }
    }
}
