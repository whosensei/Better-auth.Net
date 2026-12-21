using Auth.Core.Sessions;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.Jwt;

/// <summary>Registration for signed access tokens backed by a tenant session.</summary>
public static partial class JwtExtensions
{
    /// <summary>Use a dedicated secret of at least 32 random bytes from the host's secret manager.</summary>
    public static IServiceCollection AddAuthJwt(this IServiceCollection services, string issuer,
        string audience, byte[] signingKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(issuer);
        ArgumentException.ThrowIfNullOrWhiteSpace(audience);
        if (signingKey.Length < 32)
            throw new ArgumentException("JWT signing keys require at least 32 bytes.", nameof(signingKey));
        return services.AddSingleton<IAccessTokenCodec>(new JwtCodec(issuer, audience, signingKey));
    }
}
