using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Auth.SqlServer.Migrations;

/// <summary>Assign an independent local identifier to each existing and new provider connection.</summary>
[DbContext(typeof(AuthDb))]
[Migration("20261213111000_LinkedAccountIds")]
public sealed class LinkedAccountIds : Migration
{
    /// <inheritdoc/>
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        ALTER TABLE auth.SocialAccounts ADD AccountId uniqueidentifier NOT NULL
            CONSTRAINT DF_SocialAccounts_AccountId DEFAULT NEWID(), LinkedAt datetimeoffset NULL;
        CREATE UNIQUE INDEX IX_SocialAccounts_TenantId_AccountId ON auth.SocialAccounts(TenantId, AccountId);
        """);

    /// <inheritdoc/>
    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        DROP INDEX IX_SocialAccounts_TenantId_AccountId ON auth.SocialAccounts;
        ALTER TABLE auth.SocialAccounts DROP CONSTRAINT DF_SocialAccounts_AccountId;
        ALTER TABLE auth.SocialAccounts DROP COLUMN AccountId, LinkedAt;
        """);
}
