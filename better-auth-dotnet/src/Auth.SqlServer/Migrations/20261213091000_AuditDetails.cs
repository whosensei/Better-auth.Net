using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Auth.SqlServer.Migrations;

/// <summary>Safe change summaries and explicit session issuance.</summary>
[DbContext(typeof(AuthDb))]
[Migration("20261213091000_AuditDetails")]
public sealed class AuditDetails : Migration
{
    /// <inheritdoc/>
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        ALTER TABLE auth.AuditEvents ADD Details nvarchar(3000) NULL,
            SessionIssued bit NOT NULL CONSTRAINT DF_Audit_SessionIssued DEFAULT (0);
        """);

    /// <inheritdoc/>
    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        ALTER TABLE auth.AuditEvents DROP CONSTRAINT DF_Audit_SessionIssued;
        ALTER TABLE auth.AuditEvents DROP COLUMN Details, SessionIssued;
        """);
}
