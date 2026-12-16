namespace Auth.AspNetCore;

internal sealed class ApplicationTokenService(OperationRunner runner) : IApplicationTokenService
{
    internal const string ExchangeRoute = "/application-tokens/exchange";
    internal const string RefreshRoute = "/application-tokens/refresh";

    public Task<AuthResult<TokenPair>> ExchangeAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<TokenHandler, TokenPair>(
            new(Audience.Tenant, ExchangeRoute),
            (handler, client, ct) => handler.ExchangeAsync(client), cancellation);

    public Task<AuthResult<TokenPair>> RefreshAsync(RefreshTokenRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<TokenHandler, TokenPair>(
            new(Audience.Tenant, RefreshRoute),
            (handler, client, ct) => handler.RefreshAsync(input, ct), cancellation);
}
