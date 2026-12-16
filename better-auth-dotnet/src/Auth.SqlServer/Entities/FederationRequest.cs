namespace Auth.SqlServer;

internal sealed class FederationRequest : ITenantRow
{
    public Guid TenantId { get; init; }
    public required string StateHash { get; init; }
    public required string ProviderHash { get; init; }
    public required string Nonce { get; init; }
    public DateTimeOffset ExpiresAt { get; init; }
}
