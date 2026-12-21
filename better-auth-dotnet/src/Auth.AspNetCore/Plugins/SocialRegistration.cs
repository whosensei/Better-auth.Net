using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class SocialRegistration(AuthDb db, InvitationRegistry invitations, UsernameRules usernames) : ISocialRegistration
{
    private Invitation? accepted;

    public async Task<bool> HasInvitationAsync(string hash, CancellationToken cancellation) =>
        await invitations.FindAsync(hash, cancellation) != null;

    public async Task<AuthFailure?> CheckAsync(string email, string? invitationHash, CancellationToken cancellation)
    {
        if (invitationHash != null)
        {
            var invite = await invitations.FindAsync(invitationHash, cancellation);
            if (invite == null || invite.Email != email || invitations.Accept(invite) == null) return new(403);
            accepted = invite;
        }
        else if (!db.Current!.AllowRegistration || await invitations.ReservedAsync(email, cancellation))
            return new(403);

        return await db.Users.AnyAsync(x => x.Email == email, cancellation) ? new(409, "LINK_REQUIRED") : null;
    }

    public async Task<AuthResult<PluginUser>> RegisterAsync(string email, string name, CancellationToken cancellation)
    {
        var user = new User
        {
            TenantId = db.Current!.Id, Email = email, Name = name, EmailVerified = true,
            IsExternal = accepted?.ExternalType != null, ExternalType = accepted?.ExternalType,
            CreatedByPlatformAdminId = accepted?.AdminId
        };
        if (await usernames.ApplySocialAsync(user, cancellation) is { } error) return error.As<PluginUser>();
        db.Users.Add(user);
        return new(200, ProfileMapping.Snapshot(user));
    }
}
