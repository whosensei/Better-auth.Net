namespace Auth.Abstractions;

/// <summary>Self-service account management.</summary>
public interface IAccountService
{
    /// <summary>Update display name and image.</summary>
    Task<AuthResult<Confirmation>> UpdateProfileAsync(UpdateProfileRequest input, CancellationToken cancellation = default);

    /// <summary>Request a deletion code by email.</summary>
    Task<AuthResult<Confirmation>> RequestDeletionAsync(DeleteAccountRequest input, CancellationToken cancellation = default);

    /// <summary>Permanently delete the signed-in account.</summary>
    Task<AuthResult<Confirmation>> ConfirmDeletionAsync(ConfirmEmailRequest input, CancellationToken cancellation = default);
}
