using System.Text.Json;

namespace Auth.Social;

internal sealed class SocialCallbackHandler(SocialFlow flows, TenantProviders providers,
    CodeExchange exchange, SocialAccounts accounts, GrantProtection grants)
{
    internal async Task<AuthResult<SignInOutcome>> CompleteAsync(SocialCallback input, IPluginClient client)
    {
        if (input.Code is not { Length: > 0 and <= 8192 })
            return new(400, null);
        var flow = await flows.ConsumeAsync(client, input.State, false);
        if (flow == null || providers.Find(flow.Provider) is not { } provider ||
            provider.ConfigurationHash != flow.ConfigurationHash)
            return new(401, null);
        client.Audit.Provider = provider.Name;
        if (flow.LinkSessionId != null) client.Audit.Action = "social.link";
        SocialIdentity? identity;
        try
        {
            identity = await exchange.RedeemAsync(provider, flow, input.Code, flows.Verifier(client)!, client.Cancellation);
        }
        catch (Exception error) when (!client.Cancellation.IsCancellationRequested &&
            error is HttpRequestException or JsonException or TaskCanceledException or ArgumentException)
        {
            return new(502, null);
        }
        if (identity == null) return new(401, null);
        return await accounts.CompleteAsync(provider, flow, identity, client);
    }

    internal async Task<AuthResult<SignInOutcome>> ConfirmAsync(ConfirmEmailRequest input, IPluginClient client)
    {
        var flow = await flows.ConsumeAsync(client, input.Token, true);
        if (flow == null || providers.Find(flow.Provider) is not { } provider ||
            provider.ConfigurationHash != flow.ConfigurationHash)
            return new(401, null);
        return await accounts.CompleteAsync(provider, flow,
            new SocialIdentity(flow.SubjectHash!, flow.Email, flow.Name, true,
                grants.Open(provider, flow.TenantId, flow.SubjectHash!, flow.StateHash, flow.ProtectedGrant)), client);
    }
}
