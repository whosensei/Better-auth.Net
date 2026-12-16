namespace Auth.Passwordless;

internal sealed class PasswordlessService(IPluginRunner runner) : IPasswordlessService
{
    public Task<AuthResult<Confirmation>> SendAsync(EmailChallengeRequest input, CancellationToken cancellation) =>
        runner.RunAsync<EmailIssuer, Confirmation>(new(input.Type == "magic-link" ? "/sign-in/magic-link" :
            "/email-otp/send-verification-otp", Recipient: input.Email),
            (handler, client, _) => handler.SendAsync(input, client), cancellation);

    public Task<AuthResult<SignInOutcome>> SignInAsync(EmailRedemption input, bool magicLink, CancellationToken cancellation) =>
        runner.RunAsync<EmailVerifier, SignInOutcome>(new(magicLink ? "/magic-link/verify" : "/sign-in/email-otp"),
            (handler, client, _) => handler.SignInAsync(input, magicLink, client), cancellation);

    public Task<AuthResult<Confirmation>> ConfirmAsync(string type, EmailRedemption input, CancellationToken cancellation) =>
        runner.RunAsync<EmailVerifier, Confirmation>(new("/email-otp/confirm"),
            (handler, client, _) => handler.ConfirmAsync(type, input, client), cancellation);
}
