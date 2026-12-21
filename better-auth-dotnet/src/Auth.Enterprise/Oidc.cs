namespace Auth.Enterprise;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

internal static class Oidc
{
    internal static Uri Redirect(EnterpriseProvider p, string state, string nonce, string verifier, string? email)
    {
        var challenge = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        var hint = email == null ? "" : "&login_hint=" + Uri.EscapeDataString(email);
        var scope = string.Join(" ", p.OidcOptions?.Scopes ?? ["openid", "email", "profile"]);
        return new($"{p.Login}?response_type=code&scope={Uri.EscapeDataString(scope)}&client_id={Uri.EscapeDataString(p.Audience)}" +
            $"&redirect_uri={Uri.EscapeDataString(p.Callback.AbsoluteUri)}&state={state}&nonce={nonce}" +
            $"&code_challenge_method=S256&code_challenge={challenge}{hint}");
    }

    internal static async Task<Identity?> ExchangeAsync(IHttpClientFactory clients, EnterpriseProvider p,
        string code, string nonce, string verifier, DateTimeOffset now, Registry registry, CancellationToken ct)
    {
        if (code.Length > 8192) return null;
        using var http = clients.CreateClient(EnterpriseExtensions.HttpClientName);
        var endpoints = p.Oidc!;
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoints.Token);
        var fields = new Dictionary<string,string>
        {
            ["redirect_uri"] = p.Callback.AbsoluteUri, ["grant_type"] = "authorization_code",
            ["code"] = code, ["code_verifier"] = verifier
        };
        if (p.OidcOptions?.TokenAuthentication == "client_secret_basic")
        {
            var pair = System.Net.WebUtility.UrlEncode(p.Audience) + ":" + System.Net.WebUtility.UrlEncode(endpoints.ClientSecret);
            request.Headers.Authorization = new("Basic", Convert.ToBase64String(Encoding.ASCII.GetBytes(pair)));
        }
        else
        {
            fields["client_id"] = p.Audience;
            if (p.OidcOptions?.TokenAuthentication == "private_key_jwt")
            {
                if (registry.Certificate(p.Id) is not { HasPrivateKey: true } certificate) return null;
                try
                {
                    var key = new X509SecurityKey(certificate);
                    if (p.OidcOptions.KeyId != null) key.KeyId = p.OidcOptions.KeyId;
                    fields["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
                    fields["client_assertion"] = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
                    {
                        Issuer = p.Audience, Audience = endpoints.Token.AbsoluteUri,
                        Claims = new Dictionary<string,object> { ["sub"] = p.Audience, ["jti"] = OpaqueToken.Generate() },
                        IssuedAt = now.UtcDateTime, NotBefore = now.UtcDateTime, Expires = now.UtcDateTime.AddMinutes(1),
                        SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256)
                    });
                }
                catch (Exception ex) when (ex is CryptographicException or ArgumentException or
                    InvalidOperationException or NotSupportedException) { return null; }
            }
            else fields["client_secret"] = endpoints.ClientSecret!;
        }
        request.Content = new FormUrlEncodedContent(fields);
        try
        {
            using var response = await http.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode) return null;
            using var payload = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
            if (payload.RootElement.ValueKind != JsonValueKind.Object ||
                !payload.RootElement.TryGetProperty("id_token", out var id) || id.ValueKind != JsonValueKind.String) return null;
            var keys = await registry.SigningKeys.GetAsync(registry.TenantId, p, http, now, null, ct);
            var result = await Validate(keys);
            if (!result.IsValid && result.Exception is SecurityTokenSignatureKeyNotFoundException or SecurityTokenInvalidSignatureException)
            {
                var refreshed = await registry.SigningKeys.GetAsync(registry.TenantId, p, http, now, keys, ct);
                if (!ReferenceEquals(refreshed, keys)) result = await Validate(refreshed);
            }

            Task<TokenValidationResult> Validate(IList<SecurityKey> signingKeys) =>
                new JsonWebTokenHandler().ValidateTokenAsync(id.GetString(), new TokenValidationParameters
            {
                ValidIssuer = p.Issuer, ValidAudience = p.Audience, IgnoreTrailingSlashWhenValidatingAudience = false,
                ValidateIssuerSigningKey = true, IssuerSigningKeys = signingKeys,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256], ClockSkew = p.Skew
            });
            if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt ||
                !jwt.TryGetPayloadValue<string>("nonce", out var actual) || nonce != actual ||
                string.IsNullOrWhiteSpace(jwt.Subject)) return null;

            using var claims = JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(jwt.EncodedPayload));
            if (!Unique(claims.RootElement) || Text(claims.RootElement, "sub") != jwt.Subject ||
                !claims.RootElement.TryGetProperty("iat", out var issued) || issued.ValueKind != JsonValueKind.Number ||
                (jwt.Audiences.Skip(1).Any() || claims.RootElement.TryGetProperty("azp", out _)) &&
                Text(claims.RootElement, "azp") != p.Audience) return null;
            if (p.OidcOptions?.UserInfo is not { } endpoint) return Read(claims.RootElement);
            if (Text(payload.RootElement, "access_token") is not { Length: > 0 and <= 16384 } access ||
                access.Any(c => c < '!' || c > '~')) return null;
            using var profile = new HttpRequestMessage(HttpMethod.Get, endpoint);
            profile.Headers.Authorization = new("Bearer", access);
            using var info = await http.SendAsync(profile, ct);
            if (!info.IsSuccessStatusCode) return null;
            using var document = JsonDocument.Parse(await info.Content.ReadAsByteArrayAsync(ct));
            var root = document.RootElement;
            if (!Unique(root) || Text(root, "sub") != jwt.Subject) return null;
            return Read(root);

            Identity? Read(JsonElement source)
            {
                if (!source.TryGetProperty(p.Mapping?.EmailVerified ?? "email_verified", out var verified) ||
                    verified.ValueKind != JsonValueKind.True) return null;
                return ProfileMapping.Read(p, jwt.Subject, key => Text(source, key));
            }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is HttpRequestException or
            OperationCanceledException or FormatException or JsonException or ArgumentException or SecurityTokenException) { return null; }
    }

    private static bool Unique(JsonElement data) => data.ValueKind == JsonValueKind.Object &&
        data.EnumerateObject().GroupBy(p => p.Name).All(group => group.Count() == 1);

    private static string? Text(JsonElement data, string key) =>
        data.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
