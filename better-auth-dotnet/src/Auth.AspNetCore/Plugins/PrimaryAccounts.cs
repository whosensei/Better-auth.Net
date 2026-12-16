using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Auth.AspNetCore;

using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

internal sealed class PrimaryAccounts(AuthDb db, InvitationRegistry invitations, CredentialChanges changes,
    TimeProvider clock) : IPrimaryAccounts
{
    public async Task<PluginUser?> FindAsync(string email, CancellationToken cancellation)
    {
        var user = await db.Users.SingleOrDefaultAsync(u => u.Email == email, cancellation);
        return user == null ? null : ProfileMapping.Snapshot(user);
    }

    public async Task<PluginUser?> FindByIdAsync(Guid id, CancellationToken cancellation)
    {
        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == id, cancellation);
        return user == null ? null : ProfileMapping.Snapshot(user);
    }

    public async Task<bool> CanRegisterAsync(string email, CancellationToken cancellation) =>
        db.Current!.AllowRegistration && !await invitations.ReservedAsync(email, cancellation);

    public PluginUser Verify(string email, string name, Guid? owner)
    {
        var user = owner.HasValue ? db.Users.Local.Single(u => u.Id == owner && u.Email == email) :
            db.Users.Add(new User { TenantId = db.Current!.Id, Name = name, Email = email }).Entity;
        user.EmailVerified = true;
        return ProfileMapping.Snapshot(user);
    }

    public async Task<AuthResult<Confirmation>> ApplyAsync(EmailTicket ticket, string? password, CancellationToken cancellation)
    {
        var now = clock.GetUtcNow();
        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == ticket.OwnerId &&
            u.CredentialVersion == ticket.Version && !(u.SuspendedUntil > now), cancellation);
        if (user == null || await db.Set<DirectoryUser>().AnyAsync(u => u.UserId == user.Id, cancellation) ||
            (ticket.Kind != "change-email" && user.Email != ticket.Email)) return new(400, null);
        var purpose = ticket.Kind switch
        {
            "email-verification" => CredentialPurpose.VerifyEmail,
            "forget-password" => CredentialPurpose.ResetPassword,
            "change-email" => CredentialPurpose.ChangeEmail,
            _ => throw new InvalidOperationException("Unknown email proof purpose.")
        };
        return await changes.ApplyAsync(user, purpose, ticket.Email, password, cancellation);
    }
}
