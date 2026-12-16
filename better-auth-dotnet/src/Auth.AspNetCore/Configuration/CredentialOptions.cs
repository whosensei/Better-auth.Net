using Auth.Core.Credentials;

namespace Auth.AspNetCore;

/// <summary>Resolves verification and expiry settings using the tenant's immutable ID and slug.</summary>
public sealed class CredentialOptions
{
    /// <summary>Defaults to optional verification, a 30-minute reset and one-hour verification.</summary>
    public Func<Guid, string, CredentialPolicy> ForTenant { get; set; } = (_, _) => new();
}
