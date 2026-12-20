namespace Auth.Passwordless;

internal sealed class PhoneNumberService(IPluginRunner runner) : IPhoneNumberService
{
    public Task<AuthResult<Confirmation>> SendOtpAsync(PhoneRequest input, CancellationToken cancellation) =>
        runner.RunAsync<PhoneProofs, Confirmation>(new("/phone-number/send-otp", Recipient: input.PhoneNumber),
            (proofs, client, _) => proofs.SendAsync(input.PhoneNumber, false, client), cancellation);

    public Task<AuthResult<Confirmation>> ConsumeOtpAsync(string phoneNumber, string code, CancellationToken cancellation) =>
        runner.RunAsync<PhoneProofs, Confirmation>(new("/phone-number/consume-otp"),
            async (proofs, _, ct) => await proofs.ConsumeAsync(phoneNumber, code, false, ct) != null
                ? new(200, new()) : new(400, null, "INVALID_OR_EXPIRED_CODE"), cancellation);

    public Task<AuthResult<SignInOutcome>> VerifyAsync(PhoneVerification input, CancellationToken cancellation) =>
        runner.RunAsync<PhoneHandler, SignInOutcome>(new("/phone-number/verify"),
            (handler, client, _) => handler.VerifyAsync(input, client), cancellation);

    public Task<AuthResult<SignInOutcome>> SignInAsync(PhoneSignIn input, CancellationToken cancellation) =>
        runner.RunAsync<PhoneHandler, SignInOutcome>(new("/sign-in/phone-number"),
            (handler, client, _) => handler.SignInAsync(input, client), cancellation);

    public Task<AuthResult<Confirmation>> RequestPasswordResetAsync(PhoneRequest input, CancellationToken cancellation) =>
        runner.RunAsync<PhoneProofs, Confirmation>(new("/phone-number/request-password-reset", Recipient: input.PhoneNumber),
            (proofs, client, _) => proofs.SendAsync(input.PhoneNumber, true, client), cancellation);

    public Task<AuthResult<Confirmation>> ResetPasswordAsync(PhoneReset input, CancellationToken cancellation) =>
        runner.RunAsync<PhoneHandler, Confirmation>(new("/phone-number/reset-password"),
            (handler, client, _) => handler.ResetAsync(input, client), cancellation);

    public Task<AuthResult<Confirmation>> RemoveAsync(PhoneRemoval input, CancellationToken cancellation) =>
        runner.RunAsync<PhoneHandler, Confirmation>(new("/phone-number/remove"),
            (handler, client, _) => handler.RemoveAsync(input, client), cancellation);
}
