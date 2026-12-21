using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.AspNetCore;

/// <summary>Transport options for opaque tenant session credentials.</summary>
public sealed class SessionBearerOptions
{
    /// <summary>Reject unsigned session credentials, including legacy raw session cookies.</summary>
    public bool RequireSignature { get; set; }
    /// <summary>Accept a live cookie when a session bearer is invalid or revoked. Never applies to JWTs.</summary>
    public bool AllowCookieFallback { get; set; } = true;
    /// <summary>Cookie namespace under the mandatory __Host- prefix.</summary>
    public string CookiePrefix { get; set; } = "better-auth";
    /// <summary>Older verification keys retained during a signing key rollover.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public byte[][] PreviousSigningKeys { get; set; } = [];
    /// <summary>Limit session bearer transport to selected tenant slugs.</summary>
    public Func<string, bool> EnabledForTenant { get; set; } = _ => true;
}

public static partial class Endpoints
{
    /// <summary>Enable session bearer transport using a dedicated secret of at least 32 random bytes.</summary>
    public static IServiceCollection AddAuthBearer(this IServiceCollection services, byte[] signingKey,
        Action<SessionBearerOptions>? configure = null)
    {
        var options = new SessionBearerOptions();
        configure?.Invoke(options);
        services.AddSingleton(new SessionBearer(signingKey, options));
        return services.AddScoped<SessionBearerClient>();
    }
}

/// <summary>Scoped non-web transport. Bind IAuthContext first and keep each scope private to one client.</summary>
public sealed class SessionBearerClient
{
    internal bool IsExplicit { get; private set; }
    internal string? Authorization { get; private set; }

    /// <summary>Last signed credential issued to this client. Treat as a password.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string? Token { get; private set; }

    /// <summary>Present a session credential on subsequent calls. Use a fresh scope to change clients.</summary>
    public void UseToken(string token)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        IsExplicit = true;
        Authorization = "Bearer " + token;
    }

    internal void Publish(string? value)
    {
        IsExplicit = false;
        Token = value;
        Authorization = value == null ? null : "Bearer " + value;
    }
}

internal sealed class SessionBearer
{
    internal const string Header = "set-auth-token";
    private readonly byte[][] keys;
    private readonly bool requireSignature;
    private readonly Func<string, bool> enabled;
    internal string CookieName { get; }
    internal bool AllowCookieFallback { get; }
    internal bool Enabled(string slug) => enabled(slug);

    internal SessionBearer(byte[] key, SessionBearerOptions options)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (options.CookiePrefix is not { Length: > 0 and <= 100 } prefix ||
            !prefix.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
            throw new ArgumentException("Invalid session cookie prefix.", nameof(options));
        CookieName = $"__Host-{prefix}.session_token";
        keys = new[] { key }.Concat(options.PreviousSigningKeys).Select(k =>
            k is { Length: >= 32 } ? k.ToArray() : throw new ArgumentException("Expected at least 32 bytes per signing key.")).ToArray();
        requireSignature = options.RequireSignature;
        AllowCookieFallback = options.AllowCookieFallback;
        enabled = options.EnabledForTenant;
    }

    internal string Sign(string token) =>
        token + "." + Convert.ToBase64String(HMACSHA256.HashData(keys[0], Encoding.UTF8.GetBytes(token)));

    internal string? Decode(string? input)
    {
        if (input is not { Length: >= OpaqueToken.Length and <= 384 }) return null;
        var value = input.Contains('%') ? Uri.UnescapeDataString(input) : input;
        if (value.Length < OpaqueToken.Length) return null;
        var token = value[..OpaqueToken.Length];
        if (!token.All(char.IsAsciiHexDigit)) return null;
        if (value.Length == OpaqueToken.Length) return requireSignature ? null : token;
        if (value.Length != OpaqueToken.Length + 45 || value[OpaqueToken.Length] != '.') return null;
        Span<byte> signature = stackalloc byte[32];
        if (!Convert.TryFromBase64Chars(value.AsSpan(OpaqueToken.Length + 1), signature, out var size) || size != 32)
            return null;
        var bytes = Encoding.UTF8.GetBytes(token);
        foreach (var key in keys)
            if (CryptographicOperations.FixedTimeEquals(signature, HMACSHA256.HashData(key, bytes)))
                return token;
        return null;
    }
}
