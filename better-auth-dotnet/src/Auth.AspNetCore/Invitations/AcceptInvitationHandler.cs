using Auth.SqlServer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class AcceptInvitationHandler(
    IProvisioningPipeline provisioning,
    AuthProtection protection,
    AuthDb db,
    InvitationRegistry invitations,
    SessionIssuer sessions,
    TimeProvider clock,
    IPasswordHasher<User> hasher)
{
    internal async Task<AuthResult<SignInOutcome>> HandleAsync(AcceptInvitationRequest request, OperationContext client)
    {
        if (!db.Current!.AllowPassword || !invitations.Enabled) return new(403, null);
        if (request.Token is not { Length: OpaqueToken.Length }) return new(400, null);
        var invite = await invitations.FindAsync(OpaqueToken.Hash(request.Token), client.Cancellation);
        if (invite == null || invitations.Accept(invite) is not { } classification) return new(400, null);

        client.Audit.ResourceId = invite.Id;
        if (await protection.CheckNewPasswordAsync(request.Password, client.Cancellation) is { } rejected) return rejected.As<SignInOutcome>();

        var user = UserRegistration.CreateUser(new SignUpRequest(invite.Email, request.Password, request.Name),
            invite.TenantId, clock.GetUtcNow(), hasher, invite.AdminId, classification);
        if (user == null) return new(400, null);
        user.EmailVerified = true;
        try
        {
            var input = new ProvisioningRequest(user.TenantId, ProvisioningSource.Invitation, user.Email, user.Name);
            return await provisioning.RunAsync<SignInOutcome>(input, null, async name =>
            {
                user.Name = name;
                db.Users.Add(user);
                return (user.Id, await sessions.StartAsync(user, client));
            }, client.Cancellation);
        }
        catch (DbUpdateException error) when (error.IsUniqueConflict() || error is DbUpdateConcurrencyException)
        {
            return new(409, null);
        }
    }
}
