namespace Auth.Abstractions;

/// <summary>Scoped credential management operations. The library validates the caller on each call.</summary>
public interface ICredentialManagement
{
    /// <summary>Change password.</summary>
    Task<AuthResult<Confirmation>> ChangePasswordAsync(ChangePasswordRequest input, CancellationToken cancellation = default);

    /// <summary>Request password reset.</summary>
    Task<AuthResult<Confirmation>> RequestPasswordResetAsync(EmailRequest input, CancellationToken cancellation = default);

    /// <summary>Reset password.</summary>
    Task<AuthResult<Confirmation>> ResetPasswordAsync(ResetPasswordRequest input, CancellationToken cancellation = default);

    /// <summary>Change email.</summary>
    Task<AuthResult<Confirmation>> ChangeEmailAsync(ChangeEmailRequest input, CancellationToken cancellation = default);

    /// <summary>Confirm email change.</summary>
    Task<AuthResult<Confirmation>> ConfirmEmailChangeAsync(ConfirmEmailRequest input, CancellationToken cancellation = default);

    /// <summary>Send verification email.</summary>
    Task<AuthResult<Confirmation>> SendVerificationEmailAsync(EmailRequest input, CancellationToken cancellation = default);

    /// <summary>Verify email.</summary>
    Task<AuthResult<Confirmation>> VerifyEmailAsync(ConfirmEmailRequest input, CancellationToken cancellation = default);
}
