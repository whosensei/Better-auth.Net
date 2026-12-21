namespace Auth.Abstractions;

/// <summary>Trusted identity provider selection.</summary>
public sealed record EnterpriseRequest(string? ProviderId = null, string? Email = null, string? Domain = null);
/// <summary>Public discovery metadata with no credentials or private endpoints.</summary>
public sealed record EnterpriseInfo(string Id, string Protocol, string Domain);
/// <summary>Protocol response and one-time correlation state.</summary>
public sealed record EnterpriseCallback(string ProviderId, string State, string Response, bool Saml = false)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(EnterpriseCallback);
}
/// <summary>Service provider initiated federation.</summary>
public interface IEnterpriseService
{
    /// <summary>Discover trusted tenant providers, optionally by email domain.</summary>
    Task<AuthResult<IReadOnlyList<EnterpriseInfo>>> ListAsync(string? domain = null, CancellationToken cancellation = default);
    /// <summary>Begin a browser redirect using the configured tenant provider.</summary>
    Task<AuthResult<Uri>> BeginAsync(EnterpriseRequest request, CancellationToken cancellation = default);
    /// <summary>Restart an opted-in OIDC flow without accepting an unsolicited code.</summary>
    Task<AuthResult<Uri>> InitiateAsync(string providerId, CancellationToken cancellation = default);
    /// <summary>Consume the response once and apply local sign-in policy.</summary>
    Task<AuthResult<SignInOutcome>> CompleteAsync(EnterpriseCallback request, CancellationToken cancellation = default);
    /// <summary>Publish SAML service provider metadata.</summary>
    Task<AuthResult<string>> MetadataAsync(string providerId, CancellationToken cancellation = default);
}
