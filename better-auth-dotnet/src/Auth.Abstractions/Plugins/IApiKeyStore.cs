namespace Auth.Abstractions.Plugins;

/// <summary>Authorized owner set for a management operation.</summary>
public sealed record KeyOwners(Guid User, Guid[] Organizations);
/// <summary>Live budget for the stored configuration.</summary>
public sealed record KeyBudget(int Limit, TimeSpan Window, int? RefillSeconds, int? RefillAmount);

/// <summary>Tenant-scoped API key persistence. Authorization and consumption share one lock.</summary>
public interface IApiKeyStore
{
    /// <summary>Store a non-recoverable digest.</summary>
    Task AddAsync(ApiKeyInfo info, string hash, CancellationToken ct);
    /// <summary>Read owner metadata.</summary>
    Task<IReadOnlyList<ApiKeyInfo>> ListAsync(KeyOwners owner, Guid? organizationId, string? configId, CancellationToken ct);
    /// <summary>Read a key for owner updates.</summary>
    Task<ApiKeyInfo?> GetAsync(KeyOwners owner, Guid id, CancellationToken ct);
    /// <summary>Update mutable fields under a version check.</summary>
    Task UpdateAsync(ApiKeyInfo info, CancellationToken ct);
    /// <summary>Remove a key by ID or expired keys by deadline.</summary>
    Task<int> DeleteAsync(KeyOwners owner, Guid? id, DateTimeOffset now, CancellationToken ct);
    /// <summary>Check owner status and permissions, then atomically enforce quota and request budget.</summary>
    Task<AuthResult<ApiKeyPrincipal>> ConsumeAsync(string hash, DateTimeOffset now, Func<ApiKeyInfo, KeyBudget?> resolve,
        Func<ApiKeyInfo, bool> authorize, CancellationToken ct);
}
