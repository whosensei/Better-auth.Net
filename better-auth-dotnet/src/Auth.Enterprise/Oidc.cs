namespace Auth.Enterprise;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

internal static class Oidc
{
    internal static Uri Redirect(EnterpriseProvider p, string state, string nonce, string verifier)
    {
        var challenge = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        return new($"{p.Login}?response_type=code&scope=openid%20email%20profile&client_id={Uri.EscapeDataString(p.Audience)}" +
            $"&redirect_uri={Uri.EscapeDataString(p.Callback.AbsoluteUri)}&state={state}&nonce={nonce}" +
            $"&code_challenge_method=S256&code_challenge={challenge}");
    }

    internal static async Task<Identity?> ExchangeAsync(IHttpClientFactory clients, EnterpriseProvider p,
        string code, string nonce, string verifier, CancellationToken ct)
    {
        if (code.Length > 8192) return null;
        using var http = clients.CreateClient(EnterpriseExtensions.HttpClientName);
        using var form = new FormUrlEncodedContent(new Dictionary<string,string>
        {
            ["client_id"] = p.Audience, ["client_secret"] = p.Oidc!.ClientSecret,
            ["redirect_uri"] = p.Callback.AbsoluteUri, ["grant_type"] = "authorization_code",
            ["code"] = code, ["code_verifier"] = verifier
        });
        try
        {
            using var response = await http.PostAsync(p.Oidc.Token, form, ct);
            if (!response.IsSuccessStatusCode) return null;
            using var payload = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
            if (payload.RootElement.ValueKind != JsonValueKind.Object ||
                !payload.RootElement.TryGetProperty("id_token", out var id) || id.ValueKind != JsonValueKind.String) return null;
            var keys = new JsonWebKeySet(await http.GetStringAsync(p.Oidc.Keys, ct));
            var result = await new JsonWebTokenHandler().ValidateTokenAsync(id.GetString(), new TokenValidationParameters
            {
                ValidIssuer = p.Issuer, ValidAudience = p.Audience, IgnoreTrailingSlashWhenValidatingAudience = false,
                ValidateIssuerSigningKey = true, IssuerSigningKeys = keys.GetSigningKeys(),
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256], ClockSkew = TimeSpan.FromSeconds(30)
            });
            if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt || jwt.Audiences.Count() != 1 ||
                !jwt.TryGetPayloadValue<string>("nonce", out var actual) || nonce != actual ||
                jwt.TryGetPayloadValue<string>("azp", out var party) && party != p.Audience ||
                !jwt.TryGetPayloadValue<bool>("email_verified", out var verified) || !verified ||
                !jwt.TryGetPayloadValue<string>("email", out var email)) return null;
            jwt.TryGetPayloadValue<string>("name", out var name);
            return new(jwt.Subject, email, name);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is HttpRequestException or
            OperationCanceledException or JsonException or ArgumentException or SecurityTokenException) { return null; }
    }
}
