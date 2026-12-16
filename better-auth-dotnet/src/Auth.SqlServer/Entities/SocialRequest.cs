namespace Auth.SqlServer;

internal sealed class SocialRequest : ITenantRow
{
    public string? ProtectedGrant { get; set; }
    public Guid TenantId { get; init; }
    public required string StateHash { get; init; }
    public required string Provider { get; init; }
    public required string ConfigurationHash { get; init; }
    public required string Nonce { get; init; }
    public string? InvitationHash { get; init; }
    public Guid? LinkSessionId { get; init; }
    public DateTimeOffset ExpiresAt { get; init; }
    public string? SubjectHash { get; init; }
    public string? Email { get; init; }
    public string? Name { get; init; }
}
