using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Auth.Social;

internal sealed class SocialFlow(IPluginTenant tenant, ISocialFlowStore store, TimeProvider clock)
{
    private const string Cookie = "__Host-auth.social";

    internal async Task<string> BeginAsync(Provider provider, IPluginClient client, Guid? sessionId, string? invitationHash, bool requestSignUp)
    {
        var state = OpaqueToken.Generate();
        var verifier = OpaqueToken.Generate();
        var now = clock.GetUtcNow();
        var flow = new SocialFlowState(tenant.Id, OpaqueToken.Hash(state + verifier), provider.Name,
            requestSignUp && provider.Generic?.DisableImplicitSignUp == true ? provider.SignUpHash : provider.ConfigurationHash,
            OpaqueToken.Generate(), now.AddMinutes(5), invitationHash, sessionId);
        await store.AddAsync(flow, client.Cancellation);
        client.State.Store(Cookie, verifier, maxAge: TimeSpan.FromMinutes(5));
        var parameters = new Dictionary<string, string?>
        {
            ["client_id"] = provider.Credentials.ClientId, ["redirect_uri"] = provider.Callback.AbsoluteUri,
            ["response_type"] = "code", ["scope"] = provider.Scope,
            ["access_type"] = provider.Name == "google" && provider.Credentials.RequestOfflineAccess ? "offline" : null,
            ["state"] = state,
            ["nonce"] = flow.Nonce, ["code_challenge_method"] = "S256",
            ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)))
        };
        if (provider.Generic is { } config)
        {
            if (config.FormPost) parameters["response_mode"] = "form_post";
            if (config.AuthorizationParameters != null)
                foreach (var pair in config.AuthorizationParameters) parameters.TryAdd(pair.Key, pair.Value);
        }
        using var query = new FormUrlEncodedContent(parameters.Where(p => p.Value != null));
        return provider.Authorize + "?" + await query.ReadAsStringAsync(client.Cancellation);
    }

    internal static void Clear(IPluginClient client) => client.State.Clear(Cookie);

    internal string? Verifier(IPluginClient client) => client.State.Read(Cookie);

    internal async Task<SocialFlowState?> ConsumeAsync(IPluginClient client, string? state, bool confirmation)
    {
        if (state is not { Length: 64 } || Verifier(client) is not { Length: 64 } verifier)
            return null;
        var hash = OpaqueToken.Hash(state + verifier);
        return await store.ConsumeAsync(hash, confirmation, client.Cancellation);
    }
}
