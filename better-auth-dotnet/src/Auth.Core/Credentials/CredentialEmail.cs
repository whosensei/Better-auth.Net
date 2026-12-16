namespace Auth.Core.Credentials;

/// <summary>A tenant-bound delivery request. Only send the code to Recipient.</summary>
public sealed record CredentialEmail(Guid TenantId, string TenantSlug, string Recipient,
    CredentialPurpose Purpose, string Token, DateTimeOffset ExpiresAt, Uri? Link = null)
{
    /// <summary>Keep credentials out of formatted logs.</summary>
    public override string ToString() => $"{Purpose} for tenant {TenantId}";
}
