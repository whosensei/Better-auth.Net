namespace Auth.Social;

internal sealed class SocialCallbackHandler(SocialFlow flows, TenantProviders providers,
    CodeExchange exchange, SocialAccounts accounts, GrantProtection grants)
{
    internal async Task<AuthResult<SignInOutcome>> CompleteAsync(SocialCallback input, IPluginClient client)
    {
        if ((input.Code == null) == (input.IdToken == null) || input.Code is { Length: 0 or > 8192 } ||
            input.IdToken is { Length: 0 or > 16384 })
            return new(400, null);
        var flow = await flows.ConsumeAsync(client, input.State, false);
        if (flow == null || providers.Find(flow.Provider) is not { } provider ||
            (provider.ConfigurationHash != flow.ConfigurationHash && provider.SignUpHash != flow.ConfigurationHash) ||
            input.Issuer != null && input.Issuer != provider.Issuer)
            return new(401, null);
        client.Audit.Provider = provider.Name;
        if (flow.LinkSessionId != null) client.Audit.Action = "social.link";
        SocialIdentity? identity;
        try
        {
            identity = await exchange.RedeemAsync(provider, flow, input, flows.Verifier(client)!, client.Cancellation);
        }
        catch (Exception error) when (!client.Cancellation.IsCancellationRequested &&
            OAuthProtocol.TransportFailure(error))
        {
            return new(502, null);
        }
        if (identity == null) return new(401, null);
        var result = await accounts.CompleteAsync(provider, flow, identity, client);
        if (provider.Generic != null && result.Value?.SocialVerificationRequired != true) SocialFlow.Clear(client);
        return result;
    }

    internal async Task<AuthResult<SignInOutcome>> ConfirmAsync(ConfirmEmailRequest input, IPluginClient client)
    {
        var flow = await flows.ConsumeAsync(client, input.Token, true);
        if (flow == null || providers.Find(flow.Provider) is not { } provider ||
            provider.ConfigurationHash != flow.ConfigurationHash)
            return new(401, null);
        if (provider.Generic != null) SocialFlow.Clear(client);
        return await accounts.CompleteAsync(provider, flow,
            new SocialIdentity(flow.SubjectHash!, flow.Email, flow.Name, true,
                grants.Open(provider, flow.TenantId, flow.SubjectHash!, flow.StateHash, flow.ProtectedGrant)), client);
    }
}
