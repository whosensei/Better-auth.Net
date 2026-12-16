namespace Auth.TwoFactor;

internal sealed class TwoFactorServerService(IPluginRunner runner) : ITwoFactorServerService
{
    public Task<AuthResult<TotpCode>> GenerateTotpAsync(TotpSecret request, CancellationToken cancellation = default) =>
        runner.RunAsync<TotpGenerator, TotpCode>(new("/two-factor/generate-totp", Write: false),
            (handler, _, _) => Task.FromResult(handler.Generate(request)), cancellation);

    public Task<AuthResult<BackupCodes>> ViewBackupCodesAsync(FactorConfirmation request, CancellationToken cancellation = default) =>
        runner.RunAsync<BackupCodeHandler, BackupCodes>(new("/two-factor/view-backup-codes"),
            (handler, client, _) => handler.ViewAsync(request, client), cancellation);
}
