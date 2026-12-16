namespace Auth.SqlServer;

internal sealed class TenantCreation
{
    public Guid TenantId { get; init; }
    public Guid AdminId { get; init; }
    public DateTimeOffset CreatedAt { get; init; }
}
