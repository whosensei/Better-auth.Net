namespace Auth.Abstractions;

/// <summary>Scoped tenant policy service operations. The library validates the caller on each call.</summary>
public interface ITenantPolicyService
{
    /// <summary>Replace the sign-in settings. Omitted provider and MFA flags revert to inheritance.</summary>
    Task<AuthResult<TenantSettings>> UpdateSettingsAsync(string slug, TenantSettingsRequest input, CancellationToken cancellation = default);

    /// <summary>Replace only the specified policy groups. Other settings remain unchanged.</summary>
    Task<AuthResult<TenantSettings>> UpdatePoliciesAsync(string slug, PolicyUpdate input, CancellationToken cancellation = default);
}
