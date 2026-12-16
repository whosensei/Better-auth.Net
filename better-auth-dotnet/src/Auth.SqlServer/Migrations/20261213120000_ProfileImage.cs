using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Auth.SqlServer.Migrations;

/// <summary>Optional profile image URL.</summary>
[DbContext(typeof(AuthDb))]
[Migration("20261213120000_ProfileImage")]
public sealed class ProfileImage : Migration
{
    /// <inheritdoc/>
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.AddColumn<string>("Image", "Users", schema: "auth", maxLength: 2048, nullable: true);

    /// <inheritdoc/>
    protected override void Down(MigrationBuilder migrationBuilder) =>
        migrationBuilder.DropColumn("Image", "Users", "auth");
}
