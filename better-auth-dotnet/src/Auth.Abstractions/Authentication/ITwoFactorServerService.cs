namespace Auth.Abstractions;

/// <summary>Trusted application operations with no HTTP routes.</summary>
public interface ITwoFactorServerService
{
    /// <summary>Calculate the current TOTP from a supplied Base32 seed under the tenant policy.</summary>
    Task<AuthResult<TotpCode>> GenerateTotpAsync(TotpSecret request, CancellationToken cancellation = default);

    /// <summary>Read unused backup codes after confirming the signed-in owner.</summary>
    Task<AuthResult<BackupCodes>> ViewBackupCodesAsync(FactorConfirmation request, CancellationToken cancellation = default);
}
