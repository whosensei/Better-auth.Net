using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class GenericOAuth : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("ALTER TABLE auth.AuditEvents ALTER COLUMN Provider varchar(64) NULL");
            migrationBuilder.AddColumn<bool>(
                name: "GenericOAuthEnabled",
                schema: "auth",
                table: "Tenants",
                type: "bit",
                nullable: true);

            migrationBuilder.AlterColumn<string>(
                name: "Provider",
                schema: "auth",
                table: "SocialRequests",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "nvarchar(16)",
                oldMaxLength: 16);

            migrationBuilder.AlterColumn<string>(
                name: "Provider",
                schema: "auth",
                table: "SocialAccounts",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "nvarchar(16)",
                oldMaxLength: 16);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                IF EXISTS (SELECT 1 FROM auth.SocialAccounts WHERE LEN(Provider) > 16)
                    OR EXISTS (SELECT 1 FROM auth.SocialRequests WHERE LEN(Provider) > 16)
                    OR EXISTS (SELECT 1 FROM auth.AuditEvents WHERE LEN(Provider) > 16)
                    THROW 50001, 'Long provider identifiers prevent this downgrade.', 1;
                ALTER TABLE auth.AuditEvents ALTER COLUMN Provider varchar(16) NULL;
                """);
            migrationBuilder.DropColumn(
                name: "GenericOAuthEnabled",
                schema: "auth",
                table: "Tenants");

            migrationBuilder.AlterColumn<string>(
                name: "Provider",
                schema: "auth",
                table: "SocialRequests",
                type: "nvarchar(16)",
                maxLength: 16,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "nvarchar(64)",
                oldMaxLength: 64);

            migrationBuilder.AlterColumn<string>(
                name: "Provider",
                schema: "auth",
                table: "SocialAccounts",
                type: "nvarchar(16)",
                maxLength: 16,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "nvarchar(64)",
                oldMaxLength: 64);
        }
    }
}
