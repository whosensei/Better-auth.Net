using Auth.SqlServer;

namespace Auth.AspNetCore;

internal sealed class SignInHandler(
    AuthDb db,
    CredentialService credentials,
    SessionIssuer sessions,
    TenantCredentialPolicy policy)
{
    internal async Task<AuthResult<SignInOutcome>> HandleAsync(SignInRequest input, OperationContext client)
    {
        if (!db.Current!.AllowPassword)
            return new(403, null);

        var email = AccountEmail.Normalize(input.Email);
        if (email == null || input.Password is not { Length: > 0 and <= 128 })
            return new(400, null);

        var (user, error) = await credentials.VerifyAsync(email, input.Password, client.Cancellation);
        if (user == null)
            return error!.As<SignInOutcome>();
        if (!user.EmailVerified && (policy.Current.RequireVerifiedEmail || sessions.RequiresVerifiedEmail))
            return new(403, null, "EMAIL_NOT_VERIFIED");
        return await sessions.StartAsync(user, client);
    }
}
