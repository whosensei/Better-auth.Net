namespace Auth.Abstractions.Plugins;

/// <summary>Minimal identity snapshot without a password hash or persistence references.</summary>
public sealed record PluginUser(Guid TenantId, UserResponse Profile, bool HasPassword, Guid CredentialVersion,
    Guid DeviceTrustVersion, DateTimeOffset? SuspendedUntil)
{
    /// <summary>Tenant-local account ID.</summary>
    public Guid Id => Profile.Id;
    /// <summary>Account address.</summary>
    public string Email => Profile.Email;
    /// <summary>Whether the address has been verified.</summary>
    public bool EmailVerified => Profile.EmailVerified;
    /// <summary>Whether enrollment has completed.</summary>
    public bool TwoFactorEnabled => Profile.TwoFactorEnabled;
}

/// <summary>Verified session identity without any bearer material.</summary>
public sealed record PluginSession(Guid Id, PluginUser User, string? SocialProvider, DateTimeOffset? CreatedAt = null,
    DateTimeOffset? ExpiresAt = null);

/// <summary>Session capabilities for the authorized operation only.</summary>
public interface IPluginClient
{
    /// <summary>Staged client state and audit context.</summary>
    IPluginState State { get; }
    /// <summary>Caller and request cancellation.</summary>
    CancellationToken Cancellation => State.Cancellation;
    /// <summary>Operation audit fields.</summary>
    PluginAudit Audit => State.Audit;
    /// <summary>Whether the caller supplied an authorization header.</summary>
    bool HasAuthorization { get; }
    /// <summary>Resolve an active session.</summary>
    Task<PluginSession?> CurrentAsync();
    /// <summary>Recheck the session against current policy and revocation state.</summary>
    Task<bool> IsActiveAsync(PluginSession session);
    /// <summary>Confirm a password or apply the host's verified owner policy.</summary>
    Task<(PluginUser? User, AuthFailure? Error)> ConfirmAsync(string? password, bool passwordRequired);
    /// <summary>Start social sign-in, including any required local challenge.</summary>
    Task<AuthResult<SignInOutcome>> StartAsync(Guid userId, string provider, bool requireFactor);
    /// <summary>Issue a session for a verified challenge in the current transaction.</summary>
    Task<AuthResult<SignInOutcome>> CompleteAsync(Guid userId, string[]? codes, string? provider);
    /// <summary>Remove the current client session after revocation.</summary>
    void ClearSession();
}
