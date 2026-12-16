namespace Auth.AspNetCore;

internal sealed class PlatformAuthService(OperationRunner runner) : IPlatformAuthService
{
    public Task<AuthResult<Administrator>> SignInAsync(SignInRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<PlatformSignInHandler, Administrator>(
            new(Audience.Platform, "/sign-in/email"),
            (handler, client, ct) => handler.HandleAsync(input, client), cancellation);

    public Task<AuthResult<Confirmation>> SignOutAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<PlatformSignOutHandler, Confirmation>(
            new(Audience.Platform, "/sign-out"),
            (handler, client, ct) => handler.HandleAsync(client), cancellation);
}
