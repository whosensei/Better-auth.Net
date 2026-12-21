namespace Auth.Abstractions;

using System.Text.Json.Serialization;

/// <summary>New or replacement trust settings. Secrets are write-only.</summary>
public sealed record ProviderRegistration(string Id, string Domain, string Issuer, string Audience, Uri? Login,
    Uri Callback, Uri? Token = null, Uri? Keys = null, string? ClientSecret = null,
    string? SigningCertificatePem = null, string? Directory = null, bool AllowRegistration = false,
    bool RequireMfa = false, Uri? Logout = null, bool AllowIdpInitiated = false, bool AllowFirstLoginBinding = false,
    EnterpriseMapping? Mapping = null, OidcClientOptions? OidcOptions = null, string? NameIdFormat = null,
    SamlOptions? SamlOptions = null, bool DiscoverOidc = false, string? SamlMetadataXml = null)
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
    /// <summary>Read a dynamic registration without credentials.</summary>
    Task<AuthResult<ProviderDetail>> GetAsync(string id, CancellationToken cancellation = default);
    /// <summary>Merge selected fields and issue a replacement DNS challenge.</summary>
    Task<AuthResult<DomainProof>> UpdateAsync(string id, ProviderUpdate update, CancellationToken cancellation = default);
    /// <summary>Enable a provider after authoritative challenge validation.</summary>
    Task<AuthResult<Confirmation>> VerifyAsync(string id, CancellationToken cancellation = default);
    /// <summary>Remove a provider.</summary>
    Task<AuthResult<Confirmation>> DeleteAsync(string id, CancellationToken cancellation = default);
}

/// <summary>Exact trusted claim or attribute names. Extra maps host field names to provider keys.</summary>
public sealed record EnterpriseMapping(string Email = "email", string? Name = null, string? EmailVerified = null,
    string? DirectoryExternalId = null, string? FirstName = null, string? LastName = null,
    IReadOnlyDictionary<string,string>? Extra = null);

/// <summary>OIDC authorization scopes, token authentication method and optional pinned UserInfo endpoint.</summary>
public sealed record OidcClientOptions(string[]? Scopes = null, string TokenAuthentication = "client_secret_post",
    Uri? UserInfo = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? KeyId = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] TimeSpan? ClockSkew = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] TimeSpan? RequestLifetime = null);

/// <summary>Additional trusted signing keys, Redirect binding signature and SAML time windows.</summary>
public sealed record SamlOptions(string[]? AdditionalSigningCertificatesPem = null, bool SignRequests = false,
    TimeSpan? ClockSkew = null, TimeSpan? RequestLifetime = null);

/// <summary>Redacted configuration and current domain verification status.</summary>
public sealed record ProviderDetail(ProviderRegistration Settings, bool Verified);

/// <summary>Omitted fields retain their values. Supplied option groups replace the whole group.</summary>
public sealed record ProviderUpdate(bool? AllowRegistration = null, bool? RequireMfa = null,
    bool? AllowIdpInitiated = null, bool? AllowFirstLoginBinding = null, EnterpriseMapping? Mapping = null,
    OidcClientOptions? OidcOptions = null, SamlOptions? SamlOptions = null, string? ClientSecret = null,
    string? SigningCertificatePem = null, string? NameIdFormat = null, Uri? Login = null, Uri? Callback = null,
    Uri? Token = null, Uri? Keys = null, Uri? Logout = null, string? SamlMetadataXml = null,
    string? Domain = null, string? Directory = null, string? Audience = null, string? Issuer = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(ProviderUpdate);
}
