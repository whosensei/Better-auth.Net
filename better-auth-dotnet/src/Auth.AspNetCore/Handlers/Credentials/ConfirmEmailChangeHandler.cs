using Auth.Core.Credentials;

namespace Auth.AspNetCore;

internal sealed class ConfirmEmailChangeHandler(
    CredentialChanges changes)
{
    internal Task<AuthResult<Confirmation>> HandleAsync(ConfirmEmailRequest input, CancellationToken cancellation) =>
        changes.RedeemAsync(input.Token, CredentialPurpose.ChangeEmail,
            null, cancellation);
}
