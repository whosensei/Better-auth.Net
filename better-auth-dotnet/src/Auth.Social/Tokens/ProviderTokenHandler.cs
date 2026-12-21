using System.Text.Json;

namespace Auth.Social;

internal sealed class ProviderTokenHandler(ISocialStore store, IPluginTenant workspace, IPluginTransactions transactions,
    TenantProviders providers, GrantProtection protection, TimeProvider clock, IHttpClientFactory clients,
    IdentityToken identityToken, OAuthProtocol protocol)
{
    internal async Task<AuthResult<ProviderAccessToken>> HandleAsync(ProviderTokenRequest request,
        IPluginClient client, bool force)
    {
        var result = await ResolveAsync(request, client, force);
        return new(result.StatusCode, result.Value?.Token, result.ErrorCode);
    }

    internal sealed record ResolvedAccount(Guid Id, string SubjectHash, Provider Provider, ProviderAccessToken Token);

    internal async Task<AuthResult<ResolvedAccount>> ResolveAsync(ProviderTokenRequest request,
        IPluginClient client, bool force)
    {
        // A local bearer token alone cannot be exchanged for delegated API access.
        if (client.HasAuthorization || await client.CurrentAsync() is not { } session)
            return new(401, null);
        if (request.AccountId == null && request.ProviderId == null) return new(400, null);
        var ct = client.Cancellation;
        var tenant = workspace.Id;
        var owner = session.User.Id.ToString("N");
        // Serialize refresh against the selected account so rotating credentials are only used once.
        await using var transaction = await transactions.BeginAsync(ct);
        var account = await store.LockAsync(session.User.Id, request, ct);
        if (account == null) return new(404, null, "ACCOUNT_NOT_FOUND");
        var provider = providers.Find(account.Provider);
        if (provider == null) return new(403, null);
        client.Audit.Provider = provider.Name;
        client.Audit.ResourceId = account.AccountId;
        var grant = protection.Open(provider, tenant, account.SubjectHash, owner, account.ProtectedGrant);
        if (grant == null) return new(409, null, "PROVIDER_REAUTH_REQUIRED");

        var now = clock.GetUtcNow();
        if (force || grant.Expires <= now.AddSeconds(5))
        {
            if (grant.Refresh == null || grant.RefreshExpires <= now)
                return new(409, null, "PROVIDER_REAUTH_REQUIRED");
            try
            {
                using var http = clients.CreateClient(SocialExtensions.HttpClientName);
                var parameters = new Dictionary<string, string>
                {
                    ["grant_type"] = "refresh_token", ["refresh_token"] = grant.Refresh,
                    ["client_id"] = provider.Credentials.ClientId, ["client_secret"] = provider.Credentials.Secret
                };
                if (provider.Name == "microsoft") parameters["scope"] = provider.Scope;
                provider = await protocol.ResolveAsync(provider, ct);
                var response = await OAuthProtocol.ExchangeAsync(http, provider, parameters, ct);
                if (response is not { ValueKind: JsonValueKind.Object } body || body.TryGetProperty("error", out _))
                    return new(409, null, "PROVIDER_REAUTH_REQUIRED");
                var next = OAuthGrant.Read(body, clock.GetUtcNow(), string.Join(" ", grant.Scopes),
                    provider.Generic?.AccessTokenLifetime);
                if (next == null || next.Expires <= clock.GetUtcNow())
                    return new(502, null, "PROVIDER_REFRESH_FAILED");
                if (body.TryGetProperty("id_token", out var token))
                {
                    // Refresh has no authorization nonce. Bind the signed identity to the original subject.
                    if (provider.Generic?.OpenIdConnect == false || token.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(token.GetString()) ||
                        (await identityToken.ValidateAsync(http, provider, token.GetString()!, null, ct))?.SubjectHash != account.SubjectHash)
                        return new(502, null, "PROVIDER_IDENTITY_MISMATCH");
                }
                if (provider.Generic is { OpenIdConnect: false } or { FetchUserInfo: true })
                {
                    var profile = await OAuthProtocol.ProfileAsync(http, provider, next.Access, ct);
                    if (OAuthProtocol.Identity(provider, profile)?.SubjectHash != account.SubjectHash)
                        return new(502, null, "PROVIDER_IDENTITY_MISMATCH");
                }
                grant = next.WithPrevious(grant);
                store.UpdateGrant(account, protection.Seal(provider, tenant, account.SubjectHash, owner, grant));
                // Finish storing a rotated credential even if the client disconnects after exchange.
                await store.SaveAsync(CancellationToken.None);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested &&
                OAuthProtocol.TransportFailure(ex))
            {
                return new(502, null, "PROVIDER_REFRESH_FAILED");
            }
        }
        await transaction.CommitAsync(CancellationToken.None);
        if (!await client.IsActiveAsync(session) || !await store.IsEnabledAsync(provider.Name, ct))
            return new(401, null);
        return new(200, new(account.AccountId, account.SubjectHash, provider,
            new(provider.Name, grant.Access, grant.Expires, grant.Scopes)));
    }
}
