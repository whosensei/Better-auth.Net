using Auth.Core.Credentials;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Auth.AspNetCore;

internal sealed class InvitationDelivery(AuthDb db, TimeProvider clock, IEnumerable<ICredentialEmailSender> senders,
    ILogger<InvitationDelivery> logger)
{
    internal async Task<AuthResult<InvitationDetails>> SendAsync(Invitation invite, CancellationToken cancellation)
    {
        if (senders.LastOrDefault() is not { } sender) return new(503, null);
        if (await db.Users.AnyAsync(u => u.Email == invite.Email, cancellation)) return new(409, null);
        var token = OpaqueToken.Generate();
        invite.TokenHash = OpaqueToken.Hash(token);
        invite.ExpiresAt = clock.GetUtcNow().AddHours(48);
        try
        {
            await db.SaveChangesAsync(cancellation);
        }
        catch (DbUpdateException error) when (error.IsUniqueConflict() || error is DbUpdateConcurrencyException)
        {
            return new(409, null);
        }

        var message = new CredentialEmail(invite.TenantId, db.Current!.Slug, invite.Email,
            CredentialPurpose.Invitation, token, invite.ExpiresAt);
        try
        {
            await sender.SendAsync(message, cancellation);
            return new(200, new InvitationDetails(invite.Id, invite.Email, invite.ExternalType, invite.ExpiresAt));
        }
        catch (Exception) when (!cancellation.IsCancellationRequested)
        {
            // A concurrent resend must keep its replacement token.
            var now = clock.GetUtcNow();
            await db.Invitations.Where(i => i.Id == invite.Id && i.TokenHash == invite.TokenHash && i.AcceptedAt == null)
                .ExecuteUpdateAsync(set => set.SetProperty(i => i.RevokedAt, now), cancellation);
            logger.LogError("Invitation delivery failed for {TenantId} {InvitationId}", invite.TenantId, invite.Id);
            return new(503, null);
        }
    }
}
