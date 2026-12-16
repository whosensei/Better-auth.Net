namespace Auth.Social;

internal sealed class ProviderTokenService(IPluginRunner runner) : IProviderTokenService
{
    public Task<AuthResult<ProviderAccessToken>> GetAccessTokenAsync(ProviderTokenRequest request,
        CancellationToken cancellation = default) => RunAsync(request, false, cancellation);

    public Task<AuthResult<ProviderAccessToken>> RefreshAsync(ProviderTokenRequest request,
        CancellationToken cancellation = default) => RunAsync(request, true, cancellation);

    private Task<AuthResult<ProviderAccessToken>> RunAsync(ProviderTokenRequest request, bool force,
        CancellationToken cancellation) =>
        runner.RunAsync<ProviderTokenHandler, ProviderAccessToken>(
            new(force ? "/provider-token/refresh" : "/provider-token/access"),
            (handler, client, _) => handler.HandleAsync(request, client, force), cancellation);
}
