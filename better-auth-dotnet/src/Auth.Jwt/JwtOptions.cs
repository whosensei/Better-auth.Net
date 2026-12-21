using Auth.Abstractions;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.Jwt;

/// <summary>Configuration for tenant assertions. The first algorithm is used by default.</summary>
public sealed record JwtOptions
{
    /// <summary>Expected issuer. The optional {tenant} placeholder expands to the validated tenant slug.</summary>
    public required string Issuer { get; init; }
    /// <summary>Permitted recipients. Session assertions include all configured audiences.</summary>
    public required string[] Audiences { get; init; }
    /// <summary>Permitted signing algorithms in preference order.</summary>
    public string[] Algorithms { get; init; } = ["EdDSA"];
    /// <summary>Maximum lifetime of an assertion.</summary>
    public TimeSpan Lifetime { get; init; } = TimeSpan.FromMinutes(15);
    /// <summary>Signing window for newly generated keys.</summary>
    public TimeSpan RotationInterval { get; init; } = TimeSpan.FromDays(30);
    /// <summary>Time after rotation during which old keys remain verifiable.</summary>
    public TimeSpan GracePeriod { get; init; } = TimeSpan.FromDays(1);
    /// <summary>Public route relative to /api/auth.</summary>
    public string JwksPath { get; init; } = "/jwks";
    /// <summary>Also send the assertion in set-auth-jwt on successful session reads.</summary>
    public bool SetSessionHeader { get; init; }
    /// <summary>Choose the subject for session assertions. Defaults to the user ID.</summary>
    public Func<UserResponse, string>? Subject { get; init; }
    /// <summary>Additional session claims. Registered and tenant/session claims are reserved.</summary>
    public Func<UserResponse, IReadOnlyDictionary<string, object?>>? Payload { get; init; }
    /// <summary>Optional tenant-specific remote public keys. The first live key per algorithm signs.</summary>
    public Func<Guid, CancellationToken, Task<IReadOnlyList<ExternalJwtKey>>>? RemoteKeys { get; init; }
    /// <summary>External signer for the exact compact JWS signing input. Return the raw signature.</summary>
    public Func<Guid, JwtPublicKey, ReadOnlyMemory<byte>, CancellationToken, Task<byte[]>>? Sign { get; init; }
}

/// <summary>Remote verification key and its eligibility for signing. Remove retired keys from the source.</summary>
public sealed record ExternalJwtKey(JwtPublicKey Key, bool CanSign);

public static partial class JwtExtensions
{
    /// <summary>Register asymmetric tenant JWT issuance, verification and JWKS alongside any access-token codec.</summary>
    public static IServiceCollection AddAuthJwt(this IServiceCollection services, JwtOptions options)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Issuer);
        if (options.Audiences.Length == 0 || options.Audiences.Any(string.IsNullOrWhiteSpace) ||
            options.Algorithms.Length == 0 || options.Algorithms.Any(a => !JwtAlgorithms.Supported(a)) ||
            options.Algorithms.Distinct().Count() != options.Algorithms.Length ||
            options.Lifetime < TimeSpan.FromSeconds(1) || options.GracePeriod < options.Lifetime ||
            options.RotationInterval < TimeSpan.FromSeconds(1) ||
            options.GracePeriod.TotalSeconds / options.RotationInterval.TotalSeconds > 100 ||
            options.RotationInterval > TimeSpan.FromDays(3650) || options.GracePeriod > TimeSpan.FromDays(3650) ||
            (options.RemoteKeys == null) != (options.Sign == null))
            throw new ArgumentException("Invalid JWT audiences, algorithms, key source or signing windows.", nameof(options));
        var path = options.JwksPath;
        if (!path.StartsWith('/') || path.Split('/').Skip(1).Any(part => part is "" or "." or ".." ||
            part.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-' or '_'))) ||
            path.ToLowerInvariant() is "/token" or "/get-session" or "/options" or "/list-sessions")
            throw new ArgumentException("Invalid JWKS path.", nameof(options));
        services.AddSingleton(options with { Algorithms = [.. options.Algorithms], Audiences = [.. options.Audiences] });
        services.AddSingleton(new JwtRoutes(path, options.SetSessionHeader));
        services.AddScoped<JwtHandler>();
        services.AddScoped<IJwtService, JwtService>();
        return services.AddScoped<IJwtServerService, JwtService>();
    }
}
