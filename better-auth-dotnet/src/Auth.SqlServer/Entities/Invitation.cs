namespace Auth.SqlServer;

internal sealed class Invitation : ITenantRow
{
    public Guid TenantId { get; init; }
    public Guid Id { get; init; } = Guid.NewGuid();
    public Guid AdminId { get; init; }
    public required string Email { get; init; }
    public string? ExternalType { get; init; }
    public required string TokenHash { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? AcceptedAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public byte[] Version { get; private set; } = [];
}
