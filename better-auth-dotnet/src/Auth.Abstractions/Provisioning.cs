using Auth.Abstractions.Plugins;

namespace Auth.Abstractions;

/// <summary>How the account entered the tenant. Only OIDC, SAML and SCIM support identity resolution.</summary>
public enum ProvisioningSource
{
    /// <summary>Administrator-created account.</summary>
    Admin,
    /// <summary>Public password registration.</summary>
    Password,
    /// <summary>Accepted password invitation.</summary>
    Invitation,
    /// <summary>Social provider registration.</summary>
    Social,
    /// <summary>Magic link registration.</summary>
    MagicLink,
    /// <summary>Email code registration.</summary>
    EmailOtp,
    /// <summary>Enterprise OpenID Connect.</summary>
    Oidc,
    /// <summary>Enterprise SAML.</summary>
    Saml,
    /// <summary>SCIM User creation.</summary>
    Scim,
    /// <summary>Verified phone registration.</summary>
    PhoneNumber
}

/// <summary>Tenant-scoped input. Subject is the verified phone number, SSO identifier or SCIM externalId.
/// Profile fields are input data, never authorization grants.</summary>
public sealed record ProvisioningRequest(Guid TenantId, ProvisioningSource Source, string Email, string Name,
    string? ProviderId = null, string? Subject = null, string? Issuer = null, string? Directory = null,
    DirectoryProfile? Profile = null, Guid? BoundUserId = null, bool Active = true,
    IReadOnlyDictionary<string,string>? Attributes = null, string? DirectoryExternalId = null)
{
    /// <inheritdoc/>
    public override string ToString() => $"{Source} provisioning for tenant {TenantId}";
}

/// <summary>Use the built-in policy, reject, or require an exact existing tenant user. No fallback on a failed match.</summary>
public sealed record IdentityResolution
{
    private IdentityResolution(bool rejected, Guid? userId) => (Rejected, UserId) = (rejected, userId);
    /// <summary>Reject this request.</summary>
    public static IdentityResolution Reject { get; } = new(true, null);
    /// <summary>Keep normal tenant policy and identity matching.</summary>
    public static IdentityResolution Default { get; } = new(false, null);
    /// <summary>Require this user. For SCIM this explicitly transfers lifecycle management to the directory.</summary>
    public static IdentityResolution Existing(Guid id) => id == Guid.Empty ? Reject : new(false, id);
    /// <summary>Whether access was denied.</summary>
    public bool Rejected { get; }
    /// <summary>Required owner when specified.</summary>
    public Guid? UserId { get; }
}
