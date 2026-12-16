using Auth.SqlServer;

namespace Auth.AspNetCore;

internal sealed class AccountConfirmation(AuthDb db, SessionReader sessions, CredentialService credentials, TimeProvider clock)
{
    internal async Task<PasswordCheck> ConfirmOwnerAsync(OperationContext client, string? password)
    {
        if (client.Authorization != null || await sessions.CurrentAsync(client) is not { } session)
            return new(null, new(401));
        if (!session.User.EmailVerified) return new(null, new(403));
        if (db.Current!.AllowPassword && session.User.PasswordHash.Length > 0)
            return await AuthenticateAsync(client, password);
        if (session.SocialProvider == null || session.CreatedAt == null ||
            session.CreatedAt <= clock.GetUtcNow().AddMinutes(-10))
            return new(null, new(401));
        return new(session.User, null);
    }

    internal async Task<PasswordCheck> AuthenticateAsync(OperationContext client, string? password, bool changingPassword = false)
    {
        if (password is not { Length: > 0 and <= 128 } || !db.Current!.AllowPassword)
            return new(null, new(401));

        var session = await sessions.CurrentAsync(client);
        if (session == null) return new(null, new(401));

        var check = await credentials.VerifyAsync(session.User.Email, password, client.Cancellation, changingPassword);
        if (check.User == null) return check;
        return check.User.Id == session.UserId && check.User.CredentialVersion == session.CredentialVersion
            ? check : new(null, new(401));
    }
}
