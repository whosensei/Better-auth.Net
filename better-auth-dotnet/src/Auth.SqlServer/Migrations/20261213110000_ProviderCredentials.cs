using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Auth.SqlServer.Migrations;

/// <summary>Encrypted OAuth grants for connected accounts and short-lived mailbox confirmations.</summary>
[DbContext(typeof(AuthDb))]
[Migration("20261213110000_ProviderCredentials")]
public sealed class ProviderCredentials : Migration
{
    /// <inheritdoc/>
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>("ProtectedGrant", "SocialAccounts", schema: "auth", nullable: true);
        migrationBuilder.AddColumn<string>("ProtectedGrant", "SocialRequests", schema: "auth", nullable: true);
    }

    /// <inheritdoc/>
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn("ProtectedGrant", "SocialAccounts", "auth");
        migrationBuilder.DropColumn("ProtectedGrant", "SocialRequests", "auth");
    }
}
