namespace Auth.Abstractions.Plugins;

/// <summary>Request-scoped persistence for guest credentials. Bind the host before accessing rows.</summary>
public interface IGuestSessionStore
{
    /// <summary>Resolve an active tenant from the host. Reject reserved and unknown hosts.</summary>
    Task<Guid?> BindAsync(string host, CancellationToken cancellation);
    /// <summary>Store a fingerprint and purge a bounded batch of expired sessions.</summary>
    Task CreateAsync(string hash, DateTimeOffset expires, CancellationToken cancellation);
    /// <summary>Check an unexpired credential in the bound tenant.</summary>
    Task<bool> ExistsAsync(string hash, CancellationToken cancellation);
    /// <summary>Revoke a guest credential.</summary>
    Task RevokeAsync(string hash, CancellationToken cancellation);
}
