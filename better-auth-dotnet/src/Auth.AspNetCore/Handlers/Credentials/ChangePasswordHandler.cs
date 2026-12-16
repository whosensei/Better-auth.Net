using Auth.Core.Credentials;

namespace Auth.AspNetCore;

internal sealed class ChangePasswordHandler(
    AuthProtection protection,
    AccountConfirmation confirmation,
    CredentialChanges changes)
{
    internal async Task<AuthResult<Confirmation>> HandleAsync(ChangePasswordRequest input, OperationContext client)
    {
        if (input.NewPassword == null || !CredentialPolicy.AcceptsPassword(input.NewPassword))
            return new(400, null);

        var (user, error) = await confirmation.AuthenticateAsync(client, input.CurrentPassword, changingPassword: true);
        if (user == null) return error!.As<Confirmation>();

        if (protection.RequiresRotation && input.CurrentPassword == input.NewPassword)
            return AuthProtection.Reused().As<Confirmation>();
        if (await protection.ScreenAsync(input.NewPassword, client.Cancellation) is { } rejected) return rejected.As<Confirmation>();

        if (!await changes.ChangePasswordAsync(user, input.NewPassword, client.Cancellation))
            return new(409, null);

        SessionCookie.Clear(client);
        return new(200, new Confirmation());
    }
}
