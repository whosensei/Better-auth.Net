using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Auth.SqlServer.Migrations;

/// <summary>Session-bound management challenges and protected recovery material.</summary>
[DbContext(typeof(AuthDb))]
[Migration("20261213140000_FactorManagement")]
public sealed class FactorManagement : Migration
{
    /// <inheritdoc/>
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<Guid>("SourceSessionId", "TwoFactorStates", schema: "auth", nullable: true);
        migrationBuilder.AddColumn<int>("ChallengeFailures", "TwoFactorStates", schema: "auth", defaultValue: 0);
        migrationBuilder.AddColumn<string>("ProtectedRecoveryCodes", "TwoFactorStates", schema: "auth", defaultValue: "[]");
        migrationBuilder.Sql("UPDATE auth.TwoFactorStates SET ChallengeHash = NULL, ProtectedEmailCode = NULL WHERE ChallengeHash IS NOT NULL");
    }

    /// <inheritdoc/>
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn("SourceSessionId", "TwoFactorStates", "auth");
        migrationBuilder.DropColumn("ChallengeFailures", "TwoFactorStates", "auth");
        migrationBuilder.DropColumn("ProtectedRecoveryCodes", "TwoFactorStates", "auth");
    }
}
