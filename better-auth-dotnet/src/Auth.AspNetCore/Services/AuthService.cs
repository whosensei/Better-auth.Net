namespace Auth.AspNetCore;

internal sealed class AuthService(OperationRunner runner) : IAuthService
{
    public Task<AuthResult<SignInOutcome>> SignUpAsync(SignUpRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<SignUpHandler, SignInOutcome>(
            new(Audience.Tenant, "/sign-up/email"),
            (handler, client, ct) => handler.HandleAsync(input, client), cancellation);

    public Task<AuthResult<SignInOutcome>> SignInAsync(SignInRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<SignInHandler, SignInOutcome>(
            new(Audience.Tenant, "/sign-in/email"),
            (handler, client, ct) => handler.HandleAsync(input, client), cancellation);

    public Task<AuthResult<Confirmation>> SignOutAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<SignOutHandler, Confirmation>(
            new(Audience.Tenant, "/sign-out"),
            (handler, client, ct) => handler.HandleAsync(client), cancellation);
}
