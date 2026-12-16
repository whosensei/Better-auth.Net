namespace Auth.SqlServer;

internal sealed class SocialAccount : ITenantRow
{
    public Guid AccountId { get; init; } = Guid.NewGuid();
    public DateTimeOffset? LinkedAt { get; init; }
    public string? ProtectedGrant { get; set; }
    public Guid TenantId { get; init; }
    public Guid UserId { get; init; }
    public User User { get; init; } = null!;
    public required string Provider { get; init; }
    public required string SubjectHash { get; init; }
}
