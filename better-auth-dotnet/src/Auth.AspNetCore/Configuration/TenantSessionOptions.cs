using Auth.Core.Sessions;

namespace Auth.AspNetCore;

/// <summary>Resolves session policy using the current tenant ID and slug.</summary>
public sealed class TenantSessionOptions
{
    /// <summary>Configure lifetime and renewal limits independently per tenant.</summary>
    public Func<Guid, string, SessionPolicy> ForTenant { get; set; } = (_, _) => new();
}
