namespace Auth.Core.Caching;

/// <summary>Optional protected projections. Callers must check the authoritative version or consume the matching one-time record before accepting a hit.</summary>
public interface IAuthReadCache
{
    /// <summary>Whether to cache tenant settings.</summary>
    bool CacheTenants { get; }
    /// <summary>Whether to cache display profiles for validated sessions.</summary>
    bool CacheSessions { get; }
    /// <summary>Cache API key permissions subject to a locked SQL version check.</summary>
    bool CacheApiKeys => false;
    /// <summary>Cache grants from versioned application permission providers.</summary>
    bool CachePermissions => false;
    /// <summary>Cache short-lived social and federation state with atomic SQL consumption.</summary>
    bool CacheTemporaryState => false;
    /// <summary>Return null for missing, unavailable or invalid data.</summary>
    Task<T?> ReadAsync<T>(Guid tenantId, string key, CancellationToken cancellation) where T : class;
    /// <summary>Store a projection for at most the specified duration.</summary>
    Task WriteAsync<T>(Guid tenantId, string key, T value, TimeSpan lifetime, CancellationToken cancellation) where T : class;
}
