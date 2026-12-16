using Auth.Core.Users;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Auth.AspNetCore;

internal sealed class InvitationRegistry(AuthDb db, TimeProvider clock, IOptions<ExternalUserOptions> types)
{
    internal bool Enabled => db.Current!.AllowRegistration || db.Current.InvitationOnly;

    internal Task<bool> ReservedAsync(string email, CancellationToken cancellation)
    {
        var now = clock.GetUtcNow();
        return db.Invitations.AnyAsync(i => i.Email == email && i.AcceptedAt == null &&
            i.RevokedAt == null && i.ExpiresAt > now, cancellation);
    }

    internal async Task<Invitation?> FindAsync(string hash, CancellationToken cancellation)
    {
        if (!Enabled) return null;
        var now = clock.GetUtcNow();
        return await db.Invitations.SingleOrDefaultAsync(i => i.TokenHash == hash &&
            i.RevokedAt == null && i.AcceptedAt == null && i.ExpiresAt > now, cancellation);
    }

    internal UserClassification? Classification(bool external, string? subtype) =>
        UserClassification.Resolve(external, subtype, types.Value.Types);

    // The caller saves the invitation and new account in the same EF transaction.
    internal UserClassification? Accept(Invitation invitation)
    {
        var classification = Classification(invitation.ExternalType != null, invitation.ExternalType);
        if (classification == null || invitation.ExpiresAt <= clock.GetUtcNow()) return null;
        invitation.AcceptedAt = clock.GetUtcNow();
        return classification;
    }
}
