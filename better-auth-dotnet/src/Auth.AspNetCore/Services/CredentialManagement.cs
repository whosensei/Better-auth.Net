namespace Auth.AspNetCore;

internal sealed class CredentialManagement(OperationRunner runner) : ICredentialManagement
{
    public Task<AuthResult<Confirmation>> ChangePasswordAsync(ChangePasswordRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<ChangePasswordHandler, Confirmation>(
            new(Audience.Tenant, "/change-password"),
            (handler, client, ct) => handler.HandleAsync(input, client), cancellation);

    public Task<AuthResult<Confirmation>> RequestPasswordResetAsync(EmailRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<RequestPasswordResetHandler, Confirmation>(
            new(Audience.Tenant, "/request-password-reset", Recipient: input.Email),
            (handler, client, ct) => handler.HandleAsync(input, ct), cancellation);

    public Task<AuthResult<Confirmation>> ResetPasswordAsync(ResetPasswordRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<ResetPasswordHandler, Confirmation>(
            new(Audience.Tenant, "/reset-password"),
            (handler, client, ct) => handler.HandleAsync(input, ct), cancellation);

    public Task<AuthResult<Confirmation>> ChangeEmailAsync(ChangeEmailRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<ChangeEmailHandler, Confirmation>(
            new(Audience.Tenant, "/change-email"),
            (handler, client, ct) => handler.HandleAsync(input, client), cancellation);

    public Task<AuthResult<Confirmation>> ConfirmEmailChangeAsync(ConfirmEmailRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<ConfirmEmailChangeHandler, Confirmation>(
            new(Audience.Tenant, "/confirm-email-change"),
            (handler, client, ct) => handler.HandleAsync(input, ct), cancellation);

    public Task<AuthResult<Confirmation>> SendVerificationEmailAsync(EmailRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<SendVerificationEmailHandler, Confirmation>(
            new(Audience.Tenant, "/send-verification-email", Recipient: input.Email),
            (handler, client, ct) => handler.HandleAsync(input, ct), cancellation);

    public Task<AuthResult<Confirmation>> VerifyEmailAsync(ConfirmEmailRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<VerifyEmailHandler, Confirmation>(
            new(Audience.Tenant, "/verify-email"),
            (handler, client, ct) => handler.HandleAsync(input, ct), cancellation);
}
