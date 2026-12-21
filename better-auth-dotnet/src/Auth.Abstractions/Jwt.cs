using System.Text.Json;
using System.Text.Json.Serialization;

namespace Auth.Abstractions;

/// <summary>Session-based JWT issuance and public key discovery for the bound tenant.</summary>
public interface IJwtService
{
    /// <summary>Issue a JWT for a live tenant session.</summary>
    Task<AuthResult<JwtResponse>> GetTokenAsync(CancellationToken cancellation = default);

    /// <summary>Return the public verification keys, including keys in their grace period.</summary>
    Task<AuthResult<JwtKeySet>> GetJwksAsync(CancellationToken cancellation = default);
}

/// <summary>Trusted server operations. Never expose arbitrary signing as a public route.</summary>
public interface IJwtServerService
{
    /// <summary>Sign server-selected claims with a live tenant key.</summary>
    Task<AuthResult<JwtResponse>> SignJwtAsync(JwtSignRequest request, CancellationToken cancellation = default);

    /// <summary>Validate a signed assertion without checking the originating session.</summary>
    Task<AuthResult<JsonElement>> VerifyJwtAsync(string token, CancellationToken cancellation = default);
}

/// <summary>JWT response containing a sensitive credential.</summary>
public sealed record JwtResponse(string Token)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(JwtResponse);
}

/// <summary>Trusted subject, additional claims and optional signing overrides.</summary>
public sealed record JwtSignRequest(string Subject, IReadOnlyDictionary<string, object?>? Claims = null,
    string? Algorithm = null, string? KeyId = null, TimeSpan? Lifetime = null, string? Audience = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(JwtSignRequest);
}

/// <summary>Public key set for a single tenant.</summary>
public sealed record JwtKeySet(IReadOnlyList<JwtPublicKey> Keys);

/// <summary>Allowlisted public JWK members. Private parameters cannot be serialized.</summary>
public sealed record JwtPublicKey(string Kid, string Alg, string Kty,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Crv = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? X = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Y = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? N = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? E = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Pub = null)
{
    /// <summary>Signature verification key.</summary>
    public string Use => "sig";
}

/// <summary>Optional JWT HTTP behavior registered by the plugin.</summary>
public sealed record JwtRoutes(string JwksPath, bool SetSessionHeader);
