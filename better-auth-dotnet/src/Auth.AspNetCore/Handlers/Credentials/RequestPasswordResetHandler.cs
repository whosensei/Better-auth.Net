using Auth.Core.Credentials;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class RequestPasswordResetHandler(
    AuthDb db, TimeProvider clock, AuditSubject audit,
    IEnumerable<CredentialTokenIssuer> issuers)
{
    internal async Task<AuthResult<Confirmation>> HandleAsync(EmailRequest input, CancellationToken cancellation)
    {
        if (issuers.LastOrDefault() is not { } issuer) return new(503, null);
        var email = AccountEmail.Normalize(input.Email);
        if (email == null)
            return new(400, null);

        var user = await db.Users.SingleOrDefaultAsync(u => u.Email == email, cancellation);
        audit.UserId = user?.Id;
        if (user != null && !(user.SuspendedUntil > clock.GetUtcNow()) && db.Current!.AllowPassword)
            await issuer.SendAsync(user, CredentialPurpose.ResetPassword, user.Email, cancellation);

        return new(200, new Confirmation());
    }
}
