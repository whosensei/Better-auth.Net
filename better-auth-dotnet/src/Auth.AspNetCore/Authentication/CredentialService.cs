using Auth.SqlServer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed record PasswordCheck(User? User, AuthFailure? Error);

internal sealed class CredentialService(AuthDb db, AuditSubject audit, IPasswordHasher<User> hasher, AuthProtection protection, TimeProvider clock)
{
    internal async Task<PasswordCheck> VerifyAsync(string email, string password, CancellationToken cancellation,
        bool changingPassword = false)
    {
        var user = await db.Users.SingleOrDefaultAsync(u => u.Email == email, cancellation);
        return await VerifyUserAsync(user, email, password, cancellation, changingPassword);
    }

    internal async Task<PasswordCheck> VerifyUserAsync(User? user, string email, string password,
        CancellationToken cancellation, bool changingPassword = false)
    {
        audit.UserId = user?.Id;
        var account = user?.Email ?? email;
        if (await protection.ReservePasswordAsync(account, cancellation) is { } limit)
            return new(null, limit);

        if (user == null || user.SuspendedUntil > clock.GetUtcNow() || user.PasswordHash.Length == 0)
        {
            hasher.HashPassword(new User { Email = email, Name = "" }, password);
            return new(null, new(401));
        }
        var result = hasher.VerifyHashedPassword(user, user.PasswordHash, password);
        if (result == PasswordVerificationResult.Failed)
            return new(null, new(401));

        await protection.ClearFailuresAsync(account, cancellation);
        if (!changingPassword && protection.IsExpired(user.PasswordChangedAt))
            return new(null, AuthProtection.Expired());
        if (result == PasswordVerificationResult.SuccessRehashNeeded)
            user.PasswordHash = hasher.HashPassword(user, password);
        return new(user, null);
    }
}
