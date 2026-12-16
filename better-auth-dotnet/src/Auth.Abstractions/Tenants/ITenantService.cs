namespace Auth.Abstractions;

/// <summary>Scoped tenant service operations. The library validates the caller on each call.</summary>
public interface ITenantService
{
    /// <summary>List tenants.</summary>
    Task<AuthResult<IReadOnlyList<TenantSummary>>> ListTenantsAsync(int offset = 0, CancellationToken cancellation = default);

    /// <summary>Create tenant.</summary>
    Task<AuthResult<CreatedTenant>> CreateTenantAsync(CreateTenantRequest input, CancellationToken cancellation = default);

    /// <summary>Get tenant.</summary>
    Task<AuthResult<TenantSettings>> GetTenantAsync(string slug, CancellationToken cancellation = default);

    /// <summary>Suspend tenant.</summary>
    Task<AuthResult<TenantSettings>> SuspendTenantAsync(string slug, CancellationToken cancellation = default);

    /// <summary>Reactivate tenant.</summary>
    Task<AuthResult<TenantSettings>> ReactivateTenantAsync(string slug, CancellationToken cancellation = default);
}
