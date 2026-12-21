namespace Auth.SqlServer;

internal sealed class TwoFactorState : ITenantRow
{
    public Guid TenantId { get; init; }
    public Guid UserId { get; init; }
    public User User { get; init; } = null!;
    public string? ProtectedSecret { get; set; }
    public long LastAcceptedStep { get; set; } = -1;
    public Guid? SourceSessionId { get; set; }
    public int ChallengeFailures { get; set; }
    public string[] ProtectedRecoveryCodes { get; set; } = [];
    public string[] RecoveryHashes { get; set; } = [];

    // Only the latest challenge for this tenant identity may complete.
    public string? ChallengeHash { get; set; }
    public bool? UsernameRememberMe { get; set; }
    public string? UsernameCallback { get; set; }
    public string? SamlIndexHash { get; set; }
    public string? SocialProvider { get; set; }
    public string? Operation { get; set; }
    public Guid CredentialVersion { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public string? ProtectedEmailCode { get; set; }
    public DateTimeOffset? LastSentAt { get; set; }
    public int FailedAttempts { get; set; }
    public DateTimeOffset? LockedUntil { get; set; }
    public byte[] Version { get; private set; } = [];
}
