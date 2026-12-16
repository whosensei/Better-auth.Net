using System.Net.Http.Json;
using System.Text.Json;

namespace Auth.Social;

internal sealed class CodeExchange(IHttpClientFactory clients, IdentityToken identityToken, TimeProvider clock)
{
    internal async Task<SocialIdentity?> RedeemAsync(Provider provider, SocialFlowState flow, string code,
        string verifier, CancellationToken cancellation)
    {
        using var client = clients.CreateClient(SocialExtensions.HttpClientName);
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = code, ["code_verifier"] = verifier,
            ["client_id"] = provider.Credentials.ClientId, ["client_secret"] = provider.Credentials.Secret,
            ["redirect_uri"] = provider.Policy.Callback.AbsoluteUri
        });
        using var response = await client.PostAsync(provider.Token, content, cancellation);
        if (!response.IsSuccessStatusCode) return null;
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(cancellation);
        if (!body.TryGetProperty("id_token", out var token) || token.ValueKind != JsonValueKind.String)
            return null;

        var identity = await identityToken.ValidateAsync(client, provider, token.GetString()!, flow.Nonce, cancellation);
        return identity == null ? null : identity with { Grant = OAuthGrant.Read(body, clock.GetUtcNow(), provider.Scope) };
    }
}
