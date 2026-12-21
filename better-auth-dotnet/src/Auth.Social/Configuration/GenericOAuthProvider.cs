using System.Text.Json;

namespace Auth.Social;

/// <summary>One trusted OAuth client. Use a stable ID and issuer for each account namespace.</summary>
public sealed record GenericOAuthProvider(string Id, ProviderCredentials Credentials, Uri Issuer)
{
    /// <summary>Require a signed ID token. Disable only for plain OAuth with authoritative UserInfo.</summary>
    public bool OpenIdConnect { get; init; } = true;
    /// <summary>Optional discovery document. Defaults to the issuer's OIDC location without explicit endpoints.</summary>
    public Uri? Discovery { get; init; }
    internal int HmacBytes => IdTokenAlgorithm switch { "HS256" => 32, "HS384" => 48, "HS512" => 64, _ => 0 };

    /// <summary>Pin RS256, PS256, ES256 or confidential web-client HS256, HS384 or HS512.</summary>
    public string IdTokenAlgorithm { get; init; } = "RS256";
    /// <summary>Provider authorization scheme for profile requests.</summary>
    public string UserInfoScheme { get; init; } = "Bearer";
    /// <summary>Fixed authorization endpoint.</summary>
    public Uri? Authorization { get; init; }
    /// <summary>Fixed token endpoint.</summary>
    public Uri? Token { get; init; }
    /// <summary>Fixed public signing key set.</summary>
    public Uri? Jwks { get; init; }
    /// <summary>Fixed UserInfo endpoint.</summary>
    public Uri? UserInfo { get; init; }
    /// <summary>Fixed provider logout endpoint.</summary>
    public Uri? EndSession { get; init; }
    /// <summary>Disable provider logout even when advertised in discovery.</summary>
    public bool DisableProviderLogout { get; init; }
    /// <summary>Trusted destination registered with the provider after logout.</summary>
    public Uri? PostLogoutRedirect { get; init; }
    /// <summary>Extra trusted HTTPS origins for discovered endpoints.</summary>
    public IReadOnlyList<Uri> DiscoveryOrigins { get; init; } = [];
    /// <summary>Requested scopes. Defaults to openid, profile and email for OIDC.</summary>
    public IReadOnlyList<string>? Scopes { get; init; }
    /// <summary>Use HTTP Basic instead of client_secret_post.</summary>
    public bool BasicAuthentication { get; init; }
    /// <summary>Trust the configured source's verified email assertion for registration and linking.</summary>
    public bool TrustVerifiedEmail { get; init; }
    /// <summary>Require an existing connection or explicit account linking.</summary>
    public bool DisableSignUp { get; init; }
    /// <summary>Require a deliberate sign-up request or invitation for new registrations.</summary>
    public bool DisableImplicitSignUp { get; init; }
    /// <summary>Allow an issuer hint on start. Authorization still requires fresh browser state.</summary>
    public bool AllowIdpInitiated { get; init; }
    /// <summary>Accept a direct ID token only with the nonce and state issued by start.</summary>
    public bool AllowDirectIdToken { get; init; }
    /// <summary>Optional fixed provider-specific callback override.</summary>
    public Uri? Callback { get; init; }
    /// <summary>Ask the provider to POST to the fixed frontend callback.</summary>
    public bool FormPost { get; init; }
    /// <summary>Read UserInfo on OIDC sign-in and compare its subject with the signed subject.</summary>
    public bool FetchUserInfo { get; init; }
    /// <summary>Fallback lifetime when an access token has no expires_in value.</summary>
    public TimeSpan? AccessTokenLifetime { get; init; }
    /// <summary>Additional public authorization parameters such as prompt and audience.</summary>
    public IReadOnlyDictionary<string, string>? AuthorizationParameters { get; init; }
    /// <summary>Extra token parameters, called with true for refresh.</summary>
    public Func<bool, IReadOnlyDictionary<string, string>>? TokenParameters { get; init; }
    /// <summary>Extra headers for discovery and same-origin JWKS requests.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyDictionary<string, string>? DiscoveryHeaders { get; init; }
    /// <summary>Extra headers for token exchange and refresh.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyDictionary<string, string>? TokenHeaders { get; init; }
    /// <summary>Optional custom token transport. Return a standard OAuth token response.</summary>
    public Func<HttpRequestMessage, CancellationToken, Task<JsonElement>>? Exchange { get; init; }
    /// <summary>Optional trusted profile transport taking a sensitive access token.</summary>
    public Func<string, CancellationToken, Task<JsonElement>>? GetUserInfo { get; init; }
    /// <summary>Map the authenticated provider profile. OIDC subjects cannot be reassigned.</summary>
    public Func<JsonElement, CancellationToken, Task<OAuthProfile>>? MapProfile { get; init; }
    /// <summary>Change when host callbacks or identity policy change.</summary>
    public string Revision { get; init; } = "1";

    /// <inheritdoc/>
    public override string ToString() => Id;
}

/// <summary>Normalized provider profile. Subject must be a stable, non-recycled provider identifier.</summary>
public sealed record OAuthProfile(string? Subject, string? Email, string? Name, bool Verified = false, string? Image = null);
