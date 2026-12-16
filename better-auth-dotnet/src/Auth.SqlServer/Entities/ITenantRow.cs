namespace Auth.SqlServer;

internal interface ITenantRow
{
    Guid TenantId { get; }
}
