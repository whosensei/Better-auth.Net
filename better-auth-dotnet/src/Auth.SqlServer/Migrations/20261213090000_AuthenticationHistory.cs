using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Auth.SqlServer.Migrations;

/// <summary>Append-only operation history, independent of account deletion and tenant lifecycles.</summary>
[DbContext(typeof(AuthDb))]
[Migration("20261213090000_AuthenticationHistory")]
public sealed class AuthenticationHistory : Migration
{
    /// <inheritdoc/>
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        CREATE TABLE [auth].[AuditEvents] (
            Id bigint IDENTITY PRIMARY KEY, OccurredAt datetimeoffset NOT NULL,
            TenantId uniqueidentifier NULL, Tenant nvarchar(63) NULL,
            [Action] nvarchar(120) NOT NULL, Outcome varchar(16) NOT NULL, Status int NOT NULL,
            ErrorCode varchar(100) NULL, AdminId uniqueidentifier NULL, UserId uniqueidentifier NULL,
            ResourceId uniqueidentifier NULL, Provider varchar(16) NULL, Address varchar(64) NULL,
            Source varchar(10) NOT NULL, TraceId varchar(32) NOT NULL
        );
        CREATE INDEX IX_Audit_Tenant ON auth.AuditEvents(TenantId, OccurredAt DESC) INCLUDE (Outcome, UserId);
        CREATE INDEX IX_Audit_Time ON auth.AuditEvents(OccurredAt DESC) INCLUDE (Outcome);
        CREATE INDEX IX_Audit_User ON auth.AuditEvents(TenantId, UserId, Id DESC);
        """);

    /// <inheritdoc/>
    protected override void Down(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql("DROP TABLE [auth].[AuditEvents]");
}
