using Auth.SqlServer;
using Auth.Core.Credentials;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;

namespace Auth.AspNetCore;

internal sealed class SignUpHandler(
    UsernameRules usernames,
    IProvisioningPipeline provisioning,
    AuthProtection protection,
    AuthDb db,
    TimeProvider clock,
    IPasswordHasher<User> hasher,
    SessionIssuer sessions,
    TenantCredentialPolicy policy,
    InvitationRegistry invitations,
    IEnumerable<CredentialTokenIssuer> issuers)
{
    internal async Task<AuthResult<SignInOutcome>> HandleAsync(SignUpRequest input, OperationContext client)
    {
        if (!string.IsNullOrEmpty(input.PhoneNumber)) return new(400, null, "PHONE_NUMBER_REQUIRES_VERIFICATION");
        var tenant = db.Current!;
        if (!tenant.AllowPassword || !tenant.AllowRegistration)
            return new(403, null);

        if (await protection.CheckNewPasswordAsync(input.Password, client.Cancellation) is { } rejected) return rejected.As<SignInOutcome>();

        var user = UserRegistration.CreateUser(input, tenant.Id, clock.GetUtcNow(), hasher);
        if (user == null)
            return new(400, null);

        if (await usernames.ApplyAsync(user, input.Username, input.DisplayUsername, true, client.Cancellation) is { } error)
            return error.As<SignInOutcome>();
        if (await invitations.ReservedAsync(user.Email, client.Cancellation)) return new(409, null);
        var verify = policy.Current.RequireVerifiedEmail || sessions.RequiresVerifiedEmail;
        var issuer = verify ? issuers.LastOrDefault() : null;
        if (verify && issuer == null) return new(503, null);
        try
        {
            var request = new ProvisioningRequest(tenant.Id, ProvisioningSource.Password, user.Email, user.Name);
            var result = await provisioning.RunAsync<SignInOutcome>(request, null, async name =>
            {
                user.Name = name;
                db.Users.Add(user);
                if (!verify) return (user.Id, await sessions.StartAsync(user, client));
                await db.SaveChangesAsync(client.Cancellation);
                return (user.Id, new AuthResult<SignInOutcome>(200, new(ProfileMapping.Profile(user), VerificationRequired: true)));
            }, client.Cancellation);
            if (result.IsSuccess && issuer != null)
                await issuer.SendAsync(user, CredentialPurpose.VerifyEmail, user.Email, client.Cancellation);
            return result;
        }
        catch (DbUpdateException ex) when (ex.IsUniqueConflict())
        {
            if (user.Username != null && await usernames.TakenAsync(user.Username, user.Id, client.Cancellation))
                return UsernameRules.Taken.As<SignInOutcome>();
            return new(409, null);
        }
    }
}
