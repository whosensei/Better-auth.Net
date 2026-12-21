using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class SignInHandler(
    AuthDb db,
    UsernameRules usernames,
    IEnumerable<CredentialTokenIssuer> issuers,
    AuthProtection protection,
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
        return await FinishAsync(user, client);
    }

    internal async Task<AuthResult<SignInOutcome>> UsernameAsync(UsernameSignInRequest input, OperationContext client)
    {
        if (!db.Current!.AllowPassword) return new(403, null);
        if (!usernames.Enabled) return new(404, null);
        var invalid = new AuthResult<SignInOutcome>(401, null, "INVALID_USERNAME_OR_PASSWORD");
        if (string.IsNullOrEmpty(input.Username) || string.IsNullOrEmpty(input.Password)) return invalid;
        if (input.Password.Length > 128) return new(400, null, "PASSWORD_TOO_LONG");
        if (input.CallbackURL is { } path && (path.Length > 2048 || !path.StartsWith('/') || path.StartsWith("//", StringComparison.Ordinal) ||
            path.Contains('\\') || path.Any(c => c < '!' || c > '~'))) return new(400, null, "INVALID_CALLBACK_URL");

        var ct = client.Cancellation;
        var (key, failure) = await usernames.ParseAsync(input.Username, ct, 422);
        if (failure != null) return failure.As<SignInOutcome>();
        var account = await db.Users.SingleOrDefaultAsync(u => u.Username == key, ct);
        var (user, error) = await credentials.VerifyUserAsync(account, "username:" + key, input.Password, ct);
        if (user == null) return error!.Status == 401 ? invalid : error.As<SignInOutcome>();
        db.UsernameRememberMe = input.RememberMe;
        db.UsernameCallback = input.CallbackURL;
        return await FinishAsync(user, client);
    }

    private async Task<AuthResult<SignInOutcome>> FinishAsync(User user, OperationContext client)
    {
        if (!user.EmailVerified && (policy.Current.RequireVerifiedEmail || sessions.RequiresVerifiedEmail))
        {
            if (db.UsernameRememberMe.HasValue && usernames.SendVerification && issuers.LastOrDefault() is { } issuer)
            {
                var limit = await protection.LimitAsync(client, user.Email, new(Audience.Tenant, "/send-verification-email"));
                if (limit == null)
                    await issuer.SendAsync(user, CredentialPurpose.VerifyEmail, user.Email, client.Cancellation,
                        usernames.VerificationPage, db.UsernameCallback);
            }
            return new(403, null, "EMAIL_NOT_VERIFIED");
        }
        return await sessions.StartAsync(user, client);
    }
}
