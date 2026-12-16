using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class InvitationManagementHandler(
    AuthDb db,
    TimeProvider clock,
    InvitationRegistry invitations,
    InvitationDelivery delivery)
{
    internal async Task<AuthResult<IReadOnlyList<InvitationDetails>>> ListAsync(CancellationToken cancellation, int offset = 0)
    {
        var now = clock.GetUtcNow();
        return new(200, await db.Invitations.AsNoTracking().OrderByDescending(i => i.ExpiresAt).ThenBy(i => i.Id)
            .Skip(Math.Max(0, offset)).Take(100).Select(i => new InvitationDetails(i.Id, i.Email, i.ExternalType, i.ExpiresAt,
                i.AcceptedAt != null ? "accepted" : i.RevokedAt != null ? "revoked" :
                    i.ExpiresAt <= now ? "expired" : "pending")).ToArrayAsync(cancellation));
    }

    internal async Task<AuthResult<InvitationDetails>> CreateAsync(InviteUserRequest input, OperationContext client)
    {
        if (!invitations.Enabled) return new(403, null);
        var email = AccountEmail.Normalize(input.Email);
        if (email == null || invitations.Classification(input.IsExternal, input.ExternalType) == null)
            return new(400, null);

        var invite = new Invitation
        {
            TenantId = db.Current!.Id, Email = email, ExternalType = input.ExternalType,
            AdminId = client.Administrator!.AdminId, TokenHash = ""
        };
        db.Invitations.Add(invite);
        return await delivery.SendAsync(invite, client.Cancellation);
    }

    internal async Task<AuthResult<InvitationDetails>> ResendAsync(Guid id, CancellationToken cancellation)
    {
        if (!invitations.Enabled) return new(403, null);
        var invite = await PendingAsync(db, id, cancellation);
        return invite == null ? new(404, null) : await delivery.SendAsync(invite, cancellation);
    }

    internal async Task<AuthResult<InvitationRevocation>> RevokeAsync(Guid id, CancellationToken cancellation)
    {
        var invite = await PendingAsync(db, id, cancellation);
        if (invite == null) return new(404, null);
        invite.RevokedAt = clock.GetUtcNow();
        try
        {
            await db.SaveChangesAsync(cancellation);
            return new(200, new InvitationRevocation(true));
        }
        catch (DbUpdateConcurrencyException) { return new(409, null); }
    }

    private static Task<Invitation?> PendingAsync(AuthDb db, Guid id, CancellationToken cancellation) =>
        db.Invitations.SingleOrDefaultAsync(i => i.Id == id && i.AcceptedAt == null && i.RevokedAt == null, cancellation);
}
