using Auth.Core.Credentials;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class ChangeEmailHandler(
    AuthDb db,
    AccountConfirmation confirmation,
    IEnumerable<CredentialTokenIssuer> issuers)
{
    internal async Task<AuthResult<Confirmation>> HandleAsync(ChangeEmailRequest input, OperationContext client)
    {
        if (issuers.LastOrDefault() is not { } issuer) return new(503, null);
        var email = AccountEmail.Normalize(input.NewEmail);
        if (email == null)
            return new(400, null);

        var (user, error) = await confirmation.AuthenticateAsync(client, input.CurrentPassword);
        if (user == null) return error!.As<Confirmation>();
        if (await db.Users.AnyAsync(u => u.Email == email, client.Cancellation))
            return new(409, null);

        var sent = await issuer.SendAsync(user, CredentialPurpose.ChangeEmail, email, client.Cancellation);
        return sent ? new(200, new Confirmation()) : new(503, null);
    }
}
