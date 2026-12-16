namespace Auth.Abstractions.Plugins;

/// <summary>Detached second-factor state scoped to one owner and operation.</summary>
public sealed class FactorState(PluginUser user)
{
    /// <summary>Owner at read time.</summary>
    public PluginUser User => user;
    /// <summary>Bound tenant.</summary>
    public Guid TenantId => user.TenantId;
    /// <summary>Owner identifier.</summary>
    public Guid UserId => user.Id;
    /// <summary>Protected authenticator secret.</summary>
    public string? ProtectedSecret { get; set; }
    /// <summary>Highest spent authenticator step.</summary>
    public long LastAcceptedStep { get; set; } = -1;
    /// <summary>Originating management session.</summary>
    public Guid? SourceSessionId { get; set; }
    /// <summary>Attempts spent on the current challenge.</summary>
    public int ChallengeFailures { get; set; }
    /// <summary>Encrypted copies of unused codes.</summary>
    public string[] ProtectedRecoveryCodes { get; set; } = [];
    /// <summary>Unused code fingerprints.</summary>
    public string[] RecoveryHashes { get; set; } = [];
    /// <summary>Current challenge fingerprint.</summary>
    public string? ChallengeHash { get; set; }
    /// <summary>Provider configuration fingerprint.</summary>
    public string? SocialProvider { get; set; }
    /// <summary>Pending proof purpose.</summary>
    public string? Operation { get; set; }
    /// <summary>Credential generation at issuance.</summary>
    public Guid CredentialVersion { get; set; }
    /// <summary>Challenge deadline.</summary>
    public DateTimeOffset ExpiresAt { get; set; }
    /// <summary>Protected email proof.</summary>
    public string? ProtectedEmailCode { get; set; }
    /// <summary>Last email issuance time.</summary>
    public DateTimeOffset? LastSentAt { get; set; }
    /// <summary>Account failure counter.</summary>
    public int FailedAttempts { get; set; }
    /// <summary>Account lock deadline.</summary>
    public DateTimeOffset? LockedUntil { get; set; }
}
