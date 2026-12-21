namespace Auth.SqlServer;

internal sealed class GuestSession : ITenantRow
{
    public Guid TenantId { get; init; }
    public required string TokenHash { get; init; }
    public DateTimeOffset ExpiresAt { get; init; }
}
