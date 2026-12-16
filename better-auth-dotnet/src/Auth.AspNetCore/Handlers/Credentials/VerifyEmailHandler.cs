using Auth.Core.Credentials;

namespace Auth.AspNetCore;

internal sealed class VerifyEmailHandler(
    CredentialChanges changes)
{
    internal Task<AuthResult<Confirmation>> HandleAsync(ConfirmEmailRequest input, CancellationToken cancellation) =>
        changes.RedeemAsync(input.Token, CredentialPurpose.VerifyEmail,
            null, cancellation);
}
