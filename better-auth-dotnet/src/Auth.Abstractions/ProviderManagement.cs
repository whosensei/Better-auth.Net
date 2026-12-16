namespace Auth.Abstractions;

/// <summary>New or replacement trust settings. Secrets are write-only.</summary>
public sealed record ProviderRegistration(string Id, string Domain, string Issuer, string Audience, Uri Login,
    Uri Callback, Uri? Token = null, Uri? Keys = null, string? ClientSecret = null,
    string? SigningCertificatePem = null, string? Directory = null, bool AllowRegistration = false,
    bool RequireMfa = false, Uri? Logout = null, bool AllowIdpInitiated = false, bool AllowFirstLoginBinding = false)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(ProviderRegistration);
}
/// <summary>Publish this TXT record before the deadline.</summary>
public sealed record DomainProof(string Host, string Value, DateTimeOffset Expires);
/// <summary>Tenant trust administration.</summary>
public interface IProviderManagement
{
    /// <summary>Register or replace settings and issue a DNS challenge.</summary>
    Task<AuthResult<DomainProof>> RegisterAsync(ProviderRegistration input, CancellationToken cancellation = default);
    /// <summary>Enable a provider after authoritative challenge validation.</summary>
    Task<AuthResult<Confirmation>> VerifyAsync(string id, CancellationToken cancellation = default);
    /// <summary>Remove a provider.</summary>
    Task<AuthResult<Confirmation>> DeleteAsync(string id, CancellationToken cancellation = default);
}
