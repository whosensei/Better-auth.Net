namespace Auth.Social;

internal sealed class LinkedAccounts(IPluginRunner runner) : ILinkedAccounts
{
    public Task<AuthResult<IReadOnlyList<ProviderAccount>>> ListAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<LinkedAccountsHandler, IReadOnlyList<ProviderAccount>>(new("/social/accounts", Write: false),
            (handler, client, _) => handler.ListAsync(client), cancellation);

    public Task<AuthResult<ProviderProfile>> GetInfoAsync(ProviderTokenRequest request, CancellationToken cancellation = default) =>
        runner.RunAsync<ProviderProfileHandler, ProviderProfile>(new("/social/account-info"),
            (handler, client, _) => handler.HandleAsync(request, client), cancellation);

    public Task<AuthResult<Confirmation>> UnlinkAsync(UnlinkRequest request, CancellationToken cancellation = default) =>
        runner.RunAsync<LinkedAccountsHandler, Confirmation>(new("/social/unlink"),
            (handler, client, _) => handler.UnlinkAsync(request, client), cancellation);
}
