namespace Auth.Abstractions;

/// <summary>Scoped two factor service operations. The library validates the caller on each call.</summary>
public interface ITwoFactorService
{
    /// <summary>Get methods.</summary>
    Task<AuthResult<AvailableFactors>> GetMethodsAsync(CancellationToken cancellation = default);

    /// <summary>Enable.</summary>
    Task<AuthResult<SignInOutcome>> EnableAsync(SetupRequest request, CancellationToken cancellation = default);

    /// <summary>Disable.</summary>
    Task<AuthResult<SignInOutcome>> DisableAsync(SetupRequest request, CancellationToken cancellation = default);

    /// <summary>Send otp.</summary>
    Task<AuthResult<OtpDelivery>> SendOtpAsync(SendOtpRequest request, CancellationToken cancellation = default);

    /// <summary>Challenge an already signed-in user without issuing a new session.</summary>
    Task<AuthResult<SignInOutcome>> BeginVerificationAsync(CancellationToken cancellation = default);

    /// <summary>Verify an authenticator, email or backup proof.</summary>
    Task<AuthResult<SignInOutcome>> VerifyAsync(VerifyChallengeRequest request, CancellationToken cancellation = default);

    /// <summary>Retrieve authenticator provisioning data after confirming the owner.</summary>
    Task<AuthResult<TotpProvisioning>> GetTotpUriAsync(FactorConfirmation request, CancellationToken cancellation = default);

    /// <summary>Replace all backup codes after confirming the owner.</summary>
    Task<AuthResult<BackupCodes>> GenerateBackupCodesAsync(FactorConfirmation request, CancellationToken cancellation = default);

    /// <summary>Forget devices.</summary>
    Task<AuthResult<Confirmation>> ForgetDevicesAsync(CancellationToken cancellation = default);
}
