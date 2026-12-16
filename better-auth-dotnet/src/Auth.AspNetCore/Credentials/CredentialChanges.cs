using Auth.Core.Credentials;
using Auth.SqlServer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class CredentialChanges(AuthDb db, AuditSubject audit, TimeProvider clock, IPasswordHasher<User> hasher,
    AuthProtection protection)
{
    internal async Task<AuthResult<Confirmation>> RedeemAsync(string? code, CredentialPurpose purpose, string? newPassword,
        CancellationToken cancellation)
    {
        if (code is not { Length: OpaqueToken.Length })
            return new(400, null);

        if (purpose == CredentialPurpose.ResetPassword &&
            (!db.Current!.AllowPassword || !CredentialPolicy.AcceptsPassword(newPassword)))
            return new(400, null);

        var hash = OpaqueToken.Hash(code);
        var now = clock.GetUtcNow();
        var token = await db.CredentialTokens.Include(t => t.User).SingleOrDefaultAsync(t =>
            !(t.User.SuspendedUntil > now) && t.TokenHash == hash && t.Purpose == purpose && t.ExpiresAt > now &&
            t.CredentialVersion == t.User.CredentialVersion, cancellation);
        if (token == null)
            return new(400, null);

        db.CredentialTokens.Remove(token);
        return await ApplyAsync(token.User, purpose, token.Recipient, newPassword, cancellation);
    }

    internal async Task<AuthResult<Confirmation>> ApplyAsync(User user, CredentialPurpose purpose, string recipient,
        string? newPassword, CancellationToken cancellation)
    {
        audit.UserId = user.Id;
        switch (purpose)
        {
            case CredentialPurpose.VerifyEmail:
                user.EmailVerified = true;
                break;
            case CredentialPurpose.ResetPassword:
                if (!db.Current!.AllowPassword || !CredentialPolicy.AcceptsPassword(newPassword)) return new(400, null);
                if (await protection.ScreenAsync(newPassword!, cancellation) is { } rejection) return rejection.As<Confirmation>();
                if (ReusesPassword(user, newPassword!))
                    return AuthProtection.Reused().As<Confirmation>();
                user.PasswordChangedAt = clock.GetUtcNow();
                user.PasswordHash = hasher.HashPassword(user, newPassword!);
                break;
            case CredentialPurpose.ChangeEmail:
                user.Email = recipient;
                user.EmailVerified = true;
                break;
            default:
                return new(400, null);
        }

        var saved = await PersistAsync(user, purpose != CredentialPurpose.VerifyEmail, cancellation);
        if (saved && purpose == CredentialPurpose.ResetPassword)
            await protection.ClearFailuresAsync(user.Email, cancellation);
        return saved ? new(200, new Confirmation()) : new(400, null);
    }

    internal bool ReusesPassword(User user, string password) =>
        protection.RequiresRotation && user.PasswordHash.Length > 0 &&
        hasher.VerifyHashedPassword(user, user.PasswordHash, password) != PasswordVerificationResult.Failed;

    internal Task<bool> ChangePasswordAsync(User user, string newPassword, CancellationToken cancellation)
    {
        user.PasswordChangedAt = clock.GetUtcNow();
        user.PasswordHash = hasher.HashPassword(user, newPassword);
        return PersistAsync(user, true, cancellation);
    }

    internal async Task<bool> PersistAsync(User user, bool revokeSessions, CancellationToken cancellation)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(cancellation);
        if (revokeSessions)
            user.CredentialVersion = Guid.NewGuid();

        try
        {
            await db.SaveChangesAsync(cancellation);
            if (revokeSessions)
                await db.Sessions.Where(s => s.UserId == user.Id).ExecuteDeleteAsync(cancellation);
            await transaction.CommitAsync(cancellation);
            return true;
        }
        catch (DbUpdateException error) when (error is DbUpdateConcurrencyException || error.IsUniqueConflict())
        {
            return false;
        }
    }
}
