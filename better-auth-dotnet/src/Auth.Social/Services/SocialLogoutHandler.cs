namespace Auth.Social;

internal sealed class SocialLogoutHandler(TenantProviders providers, OAuthProtocol protocol, ISocialStore store)
{
    internal async Task<AuthResult<SocialRedirect>> LogoutAsync(string name, IPluginClient client)
    {
        if (client.HasAuthorization || await client.CurrentAsync() is not { } session)
            return new(401, null);
        var ct = client.Cancellation;
        if (providers.Find(name) is not { Generic: not null } provider ||
            !(await store.ListAsync(session.User.Id, ct)).Any(a => a.Provider == name))
            return new(404, null);
        try
        {
            provider = await protocol.ResolveAsync(provider, ct);
            return provider.LogoutEndpoint == null || provider.Generic!.DisableProviderLogout ? new(404, null) :
                new(200, new SocialRedirect(provider.LogoutEndpoint + "?client_id=" + Uri.EscapeDataString(provider.Credentials.ClientId) +
                    (provider.Generic.PostLogoutRedirect is { } target
                        ? "&post_logout_redirect_uri=" + Uri.EscapeDataString(target.AbsoluteUri) : "")));
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && OAuthProtocol.TransportFailure(ex))
        {
            return new(502, null, "PROVIDER_DISCOVERY_FAILED");
        }
    }
}
