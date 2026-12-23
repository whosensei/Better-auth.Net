namespace Auth.SqlServer;

internal sealed class Session : ITenantRow
{
    public string? PlatformSessionHash { get; init; }
    public Guid? ImpersonatedBy { get; init; }
    public Guid Id { get; init; } = Guid.NewGuid();
    public DateTimeOffset? CreatedAt { get; init; }
    public DateTimeOffset? LastSeenAt { get; set; }
    public string? UserAgent { get; init; }
    public DateTimeOffset? RefreshExpiresAt { get; init; }
    public string? RefreshTokenHash { get; init; }
    public Guid TenantId { get; init; }
    public string? Directory { get; init; }
    public string? SamlIndexHash { get; set; }
    public string? SocialProvider { get; init; }
    public bool TransientCookie { get; init; }
    public bool TwoFactorVerified { get; init; }
    public Guid CredentialVersion { get; init; }
    public Guid UserId { get; init; }
    public required string TokenHash { get; init; }
    public DateTimeOffset ExpiresAt { get; set; }
    public User User { get; init; } = null!;
}
