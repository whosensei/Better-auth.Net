using System.Text.Json;

namespace Auth.Social;

internal sealed class CodeExchange(IHttpClientFactory clients, IdentityToken identityToken, TimeProvider clock,
    OAuthProtocol protocol)
{
    internal async Task<SocialIdentity?> RedeemAsync(Provider provider, SocialFlowState flow, SocialCallback input,
        string verifier, CancellationToken cancellation)
    {
        provider = await protocol.ResolveAsync(provider, cancellation);
        using var client = clients.CreateClient(SocialExtensions.HttpClientName);
        if (input.IdToken != null)
            return provider.Generic?.AllowDirectIdToken == true
                ? await identityToken.ValidateAsync(client, provider, input.IdToken, flow.Nonce, cancellation) : null;
        var result = await OAuthProtocol.ExchangeAsync(client, provider, new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = input.Code!, ["code_verifier"] = verifier,
            ["client_id"] = provider.Credentials.ClientId, ["client_secret"] = provider.Credentials.Secret,
            ["redirect_uri"] = provider.Callback.AbsoluteUri
        }, cancellation);
        if (result is not { ValueKind: JsonValueKind.Object } body || body.TryGetProperty("error", out _)) return null;
        var grant = OAuthGrant.Read(body, clock.GetUtcNow(), provider.Scope, provider.Generic?.AccessTokenLifetime);
        SocialIdentity? signed = null;
        if (provider.Generic?.OpenIdConnect != false)
        {
            if (!body.TryGetProperty("id_token", out var token) || token.ValueKind != JsonValueKind.String)
                return null;
            signed = await identityToken.ValidateAsync(client, provider, token.GetString()!, flow.Nonce, cancellation);
            if (signed == null) return null;
            if (provider.Generic?.FetchUserInfo != true) return signed with { Grant = grant };
        }
        if (grant == null || grant.Expires <= clock.GetUtcNow()) return null;
        var profile = await OAuthProtocol.ProfileAsync(client, provider, grant.Access, cancellation);
        var identity = OAuthProtocol.Identity(provider, profile);
        if (identity == null || signed != null && signed.SubjectHash != identity.SubjectHash) return null;
        return identity with { Grant = grant };
    }
}
