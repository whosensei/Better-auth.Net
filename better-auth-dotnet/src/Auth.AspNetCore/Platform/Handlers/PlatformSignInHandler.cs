using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;

namespace Auth.AspNetCore;

internal sealed class PlatformSignInHandler(
    AuthDb db,
    IPasswordHasher<PlatformAdmin> hasher,
    TimeProvider clock,
    AuthProtection protection)
{
    internal async Task<AuthResult<Administrator>> HandleAsync(SignInRequest input, OperationContext client)
    {
        if (input.Email is not { Length: > 0 and <= 254 } || input.Password is not { Length: >= 15 and <= 128 })
            return new(401, null);

        var email = input.Email.Trim().ToLowerInvariant();
        var admin = await db.PlatformAdmins.SingleOrDefaultAsync(a => a.Email == email, client.Cancellation);
        client.Audit.ResourceId = admin?.Id;
        var account = admin?.Email ?? email;
        if (await protection.ReservePasswordAsync(account, client.Cancellation) is { } limit)
            return limit.As<Administrator>();
        if (admin == null)
        {
            hasher.HashPassword(new PlatformAdmin { Email = email }, input.Password);
            return new(401, null);
        }
        if (hasher.VerifyHashedPassword(admin, admin.PasswordHash, input.Password) == PasswordVerificationResult.Failed)
            return new(401, null);

        await protection.ClearFailuresAsync(account, client.Cancellation);
        if (protection.IsExpired(admin.PasswordChangedAt)) return AuthProtection.Expired().As<Administrator>();
        var token = OpaqueToken.Generate();
        var expires = clock.GetUtcNow().AddHours(1);
        db.PlatformSessions.Add(new PlatformSession
        {
            TokenHash = OpaqueToken.Hash(token), AdminId = admin.Id, ExpiresAt = expires
        });
        await db.SaveChangesAsync(client.Cancellation);
        client.Store(PlatformSessions.Cookie, token, expires, strict: true);
        return new(200, new Administrator(admin.Id, admin.Email));
    }
}
