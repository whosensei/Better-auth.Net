using Auth.Core.Credentials;

namespace Auth.AspNetCore;

internal sealed class ResetPasswordHandler(
    CredentialChanges changes)
{
    internal Task<AuthResult<Confirmation>> HandleAsync(ResetPasswordRequest input, CancellationToken cancellation) =>
        changes.RedeemAsync(input.Token, CredentialPurpose.ResetPassword,
            input.NewPassword, cancellation);
}
