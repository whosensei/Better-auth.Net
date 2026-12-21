using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.IdentityModel.Tokens;

namespace Auth.Jwt;

internal sealed class JwtHandler(IPluginTenant tenant, IJwtKeyStore store, IPluginProtection protection,
    JwtOptions options, TimeProvider clock)
{
    private const int MaximumLength = 16384;
    private static readonly JsonSerializerOptions Strict = new() { AllowDuplicateProperties = false };
    private static readonly HashSet<string> Reserved = new(StringComparer.OrdinalIgnoreCase)
        { "iss", "aud", "sub", "iat", "nbf", "exp", "jti", "tenant_id", "sid" };
    private string Issuer => options.Issuer.Replace("{tenant}", tenant.Slug, StringComparison.Ordinal);
    private string[] Purposes(JwtPublicKey key) => ["Auth.Jwt.v1", tenant.Id.ToString("N"), key.Alg, key.Kid];

    private Task<StoredJwtKey> CurrentAsync(string algorithm, DateTimeOffset now, CancellationToken ct) =>
        store.GetOrCreateAsync(algorithm, now, () =>
        {
            var (key, secret) = JwtAlgorithms.Generate(algorithm);
            try
            {
                var rotate = now.Add(options.RotationInterval);
                return new StoredJwtKey(key, now, rotate, rotate.Add(options.GracePeriod),
                    protection.Seal(Convert.ToBase64String(secret), Purposes(key)));
            }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }, ct);

    private async Task<ExternalJwtKey[]> ExternalAsync(CancellationToken ct)
    {
        var keys = await options.RemoteKeys!(tenant.Id, ct);
        return keys.Where(k => options.Algorithms.Contains(k.Key.Alg) && ValidId(k.Key.Kid))
            .GroupBy(k => k.Key.Kid).Where(g => g.Count() == 1).Select(g => g.Single()).ToArray();
    }

    private static bool ValidId(string? id) => id is { Length: > 0 and <= 64 } &&
        id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');

    internal async Task<AuthResult<JwtKeySet>> KeysAsync(CancellationToken ct)
    {
        if (options.RemoteKeys != null)
            return new(200, new((await ExternalAsync(ct)).Select(k => k.Key).ToArray()));
        var now = clock.GetUtcNow();
        await CurrentAsync(options.Algorithms[0], now, ct);
        var keys = await store.ListAsync(clock.GetUtcNow(), ct);
        return new(200, new(keys.Where(k => options.Algorithms.Contains(k.Alg)).ToArray()));
    }

    internal async Task<AuthResult<JwtResponse>> TokenAsync(IPluginClient client, CancellationToken ct)
    {
        if (client.HasAuthorization || await client.CurrentAsync() is not { } session)
            return new(401, null);
        var user = session.User.Profile;
        var request = new JwtSignRequest(options.Subject?.Invoke(user) ?? user.Id.ToString(), options.Payload?.Invoke(user));
        var result = await SignAsync(request, session, ct);
        if (result.IsSuccess && !await client.IsActiveAsync(session)) return new(401, null);
        return result;
    }

    internal async Task<AuthResult<JwtResponse>> SignAsync(JwtSignRequest request, PluginSession? session, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        var lifetime = request.Lifetime ?? options.Lifetime;
        if (string.IsNullOrWhiteSpace(request.Subject) || request.Claims?.Keys.Any(Reserved.Contains) == true ||
            lifetime < TimeSpan.FromSeconds(1) || lifetime > options.Lifetime ||
            request.Audience != null && !options.Audiences.Contains(request.Audience) ||
            request.Algorithm != null && !options.Algorithms.Contains(request.Algorithm) ||
            request.KeyId != null && !ValidId(request.KeyId))
            return new(400, null, "INVALID_JWT_OPTIONS");

        var algorithm = request.Algorithm ?? options.Algorithms[0];
        StoredJwtKey? local = null;
        JwtPublicKey? key;
        if (options.RemoteKeys != null)
        {
            var remote = await ExternalAsync(ct);
            key = remote.FirstOrDefault(k => k.CanSign &&
                (request.KeyId != null ? k.Key.Kid == request.KeyId : k.Key.Alg == algorithm))?.Key;
        }
        else
        {
            local = request.KeyId == null ? await CurrentAsync(algorithm, now, ct)
                : await store.FindAsync(request.KeyId, now, ct);
            key = local?.PublicKey;
        }
        if (key == null || local?.RotateAt <= now || !options.Algorithms.Contains(key.Alg) ||
            request.KeyId != null && request.KeyId != key.Kid ||
            (request.Algorithm != null || request.KeyId == null) && key.Alg != algorithm)
            return new(400, null, "INVALID_JWT_KEY");

        var expires = now.Add(lifetime);
        if (session?.ExpiresAt is { } end && end < expires) expires = end;
        if (local != null && local.RetireAt < expires) expires = local.RetireAt;
        if (expires.ToUnixTimeSeconds() <= now.ToUnixTimeSeconds()) return new(401, null);
        var claims = new Dictionary<string, object?>(request.Claims ?? new Dictionary<string, object?>())
        {
            ["iss"] = Issuer, ["sub"] = request.Subject, ["tenant_id"] = tenant.Id,
            ["aud"] = request.Audience ?? (options.Audiences.Length == 1 ? options.Audiences[0] : (object)options.Audiences),
            ["iat"] = now.ToUnixTimeSeconds(), ["nbf"] = now.ToUnixTimeSeconds(),
            ["exp"] = expires.ToUnixTimeSeconds(), ["jti"] = Guid.NewGuid()
        };
        if (session != null) claims["sid"] = session.Id;
        var header = new { alg = key.Alg, kid = key.Kid, typ = "JWT" };
        var input = Base64UrlEncoder.Encode(JsonSerializer.SerializeToUtf8Bytes(header)) + "." +
            Base64UrlEncoder.Encode(JsonSerializer.SerializeToUtf8Bytes(claims, Strict));
        if (input.Length >= MaximumLength) return new(400, null, "JWT_TOO_LARGE");
        var data = Encoding.ASCII.GetBytes(input);
        byte[] signature;
        if (local != null)
        {
            var encoded = protection.Open(local.ProtectedPrivateKey, Purposes(key));
            if (encoded == null) return new(503, null, "JWT_KEY_UNAVAILABLE");
            var secret = Convert.FromBase64String(encoded);
            try { signature = JwtAlgorithms.Sign(key.Alg, secret, data); }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }
        else
        {
            signature = await options.Sign!(tenant.Id, key, data, ct);
            if (!JwtAlgorithms.Verify(key, data, signature)) return new(503, null, "JWT_SIGNING_FAILED");
        }
        var token = input + "." + Base64UrlEncoder.Encode(signature);
        if (token.Length > MaximumLength) return new(400, null, "JWT_TOO_LARGE");
        return new(200, new JwtResponse(token));
    }

    private static string? Text(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;

    private bool Audience(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.String => options.Audiences.Contains(value.GetString()),
        JsonValueKind.Array => value.EnumerateArray().All(a => a.ValueKind == JsonValueKind.String) &&
            value.EnumerateArray().Any(a => options.Audiences.Contains(a.GetString())),
        _ => false
    };

    private static byte[] Decode(string segment)
    {
        var bytes = Base64UrlEncoder.DecodeBytes(segment);
        if (Base64UrlEncoder.Encode(bytes) != segment) throw new FormatException();
        return bytes;
    }

    internal async Task<AuthResult<JsonElement>> VerifyAsync(string token, CancellationToken ct)
    {
        var invalid = new AuthResult<JsonElement>(401, default, "INVALID_JWT");
        if (token is not { Length: > 0 and <= MaximumLength }) return invalid;
        var parts = token.Split('.');
        if (parts.Length != 3 || parts.Any(string.IsNullOrEmpty)) return invalid;
        try
        {
            var header = JsonSerializer.Deserialize<JsonElement>(Decode(parts[0]), Strict);
            if (header.ValueKind != JsonValueKind.Object || header.EnumerateObject().Count() != 3 ||
                Text(header, "typ") != "JWT" || Text(header, "kid") is not { } id || !ValidId(id) ||
                Text(header, "alg") is not { } alg || !options.Algorithms.Contains(alg)) return invalid;
            var now = clock.GetUtcNow();
            var key = options.RemoteKeys != null
                ? (await ExternalAsync(ct)).SingleOrDefault(k => k.Key.Kid == id)?.Key
                : (await store.FindAsync(id, now, ct))?.PublicKey;
            if (key == null || key.Kid != id || key.Alg != alg ||
                !JwtAlgorithms.Verify(key, Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Decode(parts[2])))
                return invalid;
            var claims = JsonSerializer.Deserialize<JsonElement>(Decode(parts[1]), Strict);
            var seconds = clock.GetUtcNow().ToUnixTimeSeconds();
            if (claims.ValueKind != JsonValueKind.Object || Text(claims, "iss") != Issuer ||
                Text(claims, "tenant_id") != tenant.Id.ToString() || string.IsNullOrWhiteSpace(Text(claims, "sub")) ||
                !claims.TryGetProperty("aud", out var aud) || !Audience(aud) ||
                !claims.TryGetProperty("exp", out var exp) || !exp.TryGetInt64(out var end) || end <= seconds ||
                !claims.TryGetProperty("iat", out var iat) || !iat.TryGetInt64(out var issued) || issued > seconds ||
                !claims.TryGetProperty("nbf", out var nbf) || !nbf.TryGetInt64(out var start) || start > seconds)
                return invalid;
            return new(200, claims);
        }
        catch (Exception ex) when (ex is FormatException or JsonException or CryptographicException or ArgumentException or InvalidOperationException)
        {
            return invalid;
        }
    }
}
