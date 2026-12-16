namespace Auth.SqlServer;

internal sealed class FederationIdentity : ITenantRow
{
    public Guid TenantId { get; init; }
    public required string ProviderHash { get; init; }
    public required string SubjectHash { get; init; }
    public Guid UserId { get; init; }
    public User User { get; init; } = null!;
}
