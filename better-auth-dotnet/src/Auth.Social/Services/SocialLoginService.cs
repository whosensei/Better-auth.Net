namespace Auth.Social;

internal sealed class SocialLoginService(IPluginRunner runner) : ISocialLoginService
{
    public Task<AuthResult<IReadOnlyList<string>>> ListProvidersAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<TenantProviders, IReadOnlyList<string>>(
            new("/social/providers", Write: false),
            (providers, _, _) => Task.FromResult(new AuthResult<IReadOnlyList<string>>(200, providers.Enabled.ToArray())), cancellation);

    public Task<AuthResult<SocialRedirect>> StartAsync(StartSocialLogin request, CancellationToken cancellation = default) =>
        runner.RunAsync<SocialStartHandler, SocialRedirect>(new("/social/start"),
            (handler, client, _) => handler.HandleAsync(request, client), cancellation);

    public Task<AuthResult<SocialRedirect>> GetLogoutUrlAsync(string provider, CancellationToken cancellation = default) =>
        runner.RunAsync<SocialLogoutHandler, SocialRedirect>(new("/social/logout-url"),
            (handler, client, _) => handler.LogoutAsync(provider, client), cancellation);

    public Task<AuthResult<SignInOutcome>> CompleteAsync(SocialCallback input, CancellationToken cancellation = default) =>
        runner.RunAsync<SocialCallbackHandler, SignInOutcome>(new("/social/complete"),
            (handler, client, _) => handler.CompleteAsync(input, client), cancellation);

    public Task<AuthResult<SignInOutcome>> ConfirmEmailAsync(ConfirmEmailRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<SocialCallbackHandler, SignInOutcome>(new("/social/confirm-email"),
            (handler, client, _) => handler.ConfirmAsync(input, client), cancellation);
}
