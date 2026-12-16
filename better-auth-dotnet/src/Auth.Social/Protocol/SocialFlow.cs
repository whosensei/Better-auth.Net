using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Auth.Social;

internal sealed class SocialFlow(IPluginTenant tenant, ISocialFlowStore store, TimeProvider clock)
{
    private const string Cookie = "__Host-auth.social";

    internal async Task<string> BeginAsync(Provider provider, IPluginClient client, Guid? sessionId, string? invitationHash)
    {
        var state = OpaqueToken.Generate();
        var verifier = OpaqueToken.Generate();
        var now = clock.GetUtcNow();
        var flow = new SocialFlowState(tenant.Id, OpaqueToken.Hash(state + verifier), provider.Name,
            provider.ConfigurationHash, OpaqueToken.Generate(), now.AddMinutes(5), invitationHash, sessionId);
        await store.AddAsync(flow, client.Cancellation);
        client.State.Store(Cookie, verifier, maxAge: TimeSpan.FromMinutes(5));
        var parameters = new Dictionary<string, string?>
        {
            ["client_id"] = provider.Credentials.ClientId, ["redirect_uri"] = provider.Policy.Callback.AbsoluteUri,
            ["response_type"] = "code", ["scope"] = provider.Scope,
            ["access_type"] = provider.Name == "google" && provider.Credentials.RequestOfflineAccess ? "offline" : null,
            ["state"] = state,
            ["nonce"] = flow.Nonce, ["code_challenge_method"] = "S256",
            ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)))
        };
        using var query = new FormUrlEncodedContent(parameters.Where(p => p.Value != null));
        return provider.Authorize + "?" + await query.ReadAsStringAsync(client.Cancellation);
    }

    internal string? Verifier(IPluginClient client) => client.State.Read(Cookie);

    internal async Task<SocialFlowState?> ConsumeAsync(IPluginClient client, string? state, bool confirmation)
    {
        if (state is not { Length: 64 } || Verifier(client) is not { Length: 64 } verifier)
            return null;
        var hash = OpaqueToken.Hash(state + verifier);
        return await store.ConsumeAsync(hash, confirmation, client.Cancellation);
    }
}
