using Auth.Core.Sessions;
using Microsoft.AspNetCore.Http;

namespace Auth.AspNetCore;

/// <summary>Resolves session policy using the current tenant ID and slug.</summary>
public sealed class TenantSessionOptions
{
    /// <summary>Minimum interval between session activity writes. Does not change session eligibility or renewal.</summary>
    public TimeSpan LastSeenInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>Exclude requests that cannot deliver a renewed credential, such as server-side rendering.</summary>
    public Func<HttpContext, bool> ShouldRenew { get; set; } = _ => true;

    /// <summary>Configure lifetime and renewal limits independently per tenant.</summary>
    public Func<Guid, string, SessionPolicy> ForTenant { get; set; } = (_, _) => new();
}
