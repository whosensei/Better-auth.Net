namespace Auth.Abstractions.Plugins;

/// <summary>Provider link without login credentials or tracked navigations.</summary>
public sealed record ProviderLink(Guid AccountId, Guid UserId, string Provider, string SubjectHash,
    DateTimeOffset? LinkedAt, string? ProtectedGrant)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(ProviderLink);
}

/// <summary>One-use provider callback or mailbox confirmation.</summary>
public sealed record SocialFlowState(Guid TenantId, string StateHash, string Provider, string ConfigurationHash,
    string Nonce, DateTimeOffset ExpiresAt, string? InvitationHash = null, Guid? LinkSessionId = null,
    string? SubjectHash = null, string? Email = null, string? Name = null, string? ProtectedGrant = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(SocialFlowState);
}

/// <summary>Tenant-scoped authorization state and confirmation challenges.</summary>
public interface ISocialFlowStore
{
    /// <summary>Persist a challenge, optionally cleaning up older expired requests.</summary>
    Task AddAsync(SocialFlowState flow, CancellationToken cancellation);
    /// <summary>Return a matching unexpired flow to exactly one caller.</summary>
    Task<SocialFlowState?> ConsumeAsync(string hash, bool confirmation, CancellationToken cancellation);
    /// <summary>Invalidate a failed delivery.</summary>
    Task RemoveAsync(string hash, CancellationToken cancellation);
}

/// <summary>Tenant-scoped provider accounts and delegated grants.</summary>
public interface ISocialStore
{
    /// <summary>Resolve the account and user by verified provider subject.</summary>
    Task<(ProviderLink? Account, PluginUser? User)> FindAsync(string provider, string subject, CancellationToken cancellation);
    /// <summary>List the owner's connections.</summary>
    Task<IReadOnlyList<ProviderLink>> ListAsync(Guid userId, CancellationToken cancellation);
    /// <summary>Lock the selected grant for rotation in the current transaction.</summary>
    Task<ProviderLink?> LockAsync(Guid userId, ProviderTokenRequest request, CancellationToken cancellation);
    /// <summary>Stage a new connection alongside registration or explicit linking.</summary>
    void Add(ProviderLink link);
    /// <summary>Stage a replacement encrypted grant for a previously loaded link.</summary>
    void UpdateGrant(ProviderLink link, string? protectedGrant);
    /// <summary>Persist staged links and grant changes.</summary>
    Task SaveAsync(CancellationToken cancellation);
    /// <summary>Reserve an owner for unlinking by rotating the expected credential version.</summary>
    Task<bool> ReserveOwnerAsync(PluginUser user, CancellationToken cancellation);
    /// <summary>Remove a connection and revoke sessions inside the owner transaction.</summary>
    Task UnlinkAsync(ProviderLink link, CancellationToken cancellation);
    /// <summary>Recheck tenant and provider availability after remote exchange.</summary>
    Task<bool> IsEnabledAsync(string provider, CancellationToken cancellation);
}

/// <summary>Registration operations sharing the provider store's unit of work.</summary>
public interface ISocialRegistration
{
    /// <summary>Check invitation validity without consuming it.</summary>
    Task<bool> HasInvitationAsync(string hash, CancellationToken cancellation);
    /// <summary>Check account availability and stage an accepted invitation, if supplied.</summary>
    Task<AuthFailure?> CheckAsync(string email, string? invitationHash, CancellationToken cancellation);
    /// <summary>Stage a verified user for atomic creation with a provider link and session or challenge.</summary>
    Task<AuthResult<PluginUser>> RegisterAsync(string email, string name, CancellationToken cancellation);
}
