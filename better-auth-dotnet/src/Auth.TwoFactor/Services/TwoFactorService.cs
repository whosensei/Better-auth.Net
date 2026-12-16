namespace Auth.TwoFactor;

internal sealed class TwoFactorService(IPluginRunner runner) : ITwoFactorService
{
    public Task<AuthResult<AvailableFactors>> GetMethodsAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<SetupHandler, AvailableFactors>(
            new("/two-factor/methods", Write: false),
            (handler, client, ct) => handler.MethodsAsync(client), cancellation);

    public Task<AuthResult<SignInOutcome>> EnableAsync(SetupRequest request, CancellationToken cancellation = default) =>
        runner.RunAsync<SetupHandler, SignInOutcome>(
            new("/two-factor/enable"),
            (handler, client, ct) => handler.EnableAsync(request, client), cancellation);

    public Task<AuthResult<SignInOutcome>> DisableAsync(SetupRequest request, CancellationToken cancellation = default) =>
        runner.RunAsync<SetupHandler, SignInOutcome>(
            new("/two-factor/disable"),
            (handler, client, ct) => handler.DisableAsync(request, client), cancellation);

    public Task<AuthResult<OtpDelivery>> SendOtpAsync(SendOtpRequest request, CancellationToken cancellation = default) =>
        runner.RunAsync<SendOtpHandler, OtpDelivery>(
            new("/two-factor/send-otp"),
            (handler, client, ct) => handler.HandleAsync(request, client), cancellation);

    public Task<AuthResult<SignInOutcome>> BeginVerificationAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<SetupHandler, SignInOutcome>(new("/two-factor/challenge"),
            (handler, client, _) => handler.BeginVerificationAsync(client), cancellation);

    public Task<AuthResult<SignInOutcome>> VerifyAsync(VerifyChallengeRequest request, CancellationToken cancellation = default) =>
        runner.RunAsync<VerifyChallengeHandler, SignInOutcome>(
            new("/two-factor/verify"),
            (handler, client, ct) => handler.HandleAsync(request, client), cancellation);

    public Task<AuthResult<TotpProvisioning>> GetTotpUriAsync(FactorConfirmation request, CancellationToken cancellation = default) =>
        runner.RunAsync<TotpHandler, TotpProvisioning>(new("/two-factor/get-totp-uri"),
            (handler, client, _) => handler.ProvisionAsync(request, client), cancellation);

    public Task<AuthResult<BackupCodes>> GenerateBackupCodesAsync(FactorConfirmation request, CancellationToken cancellation = default) =>
        runner.RunAsync<BackupCodeHandler, BackupCodes>(new("/two-factor/generate-backup-codes"),
            (handler, client, _) => handler.ReplaceAsync(request, client), cancellation);

    public Task<AuthResult<Confirmation>> ForgetDevicesAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<ForgetDevicesHandler, Confirmation>(
            new("/two-factor/forget-devices"),
            (handler, client, ct) => handler.HandleAsync(client), cancellation);
}
