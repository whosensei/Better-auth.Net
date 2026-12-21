using Auth.SqlServer;
using Auth.Core.Users;
using Microsoft.Extensions.Options;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;

namespace Auth.AspNetCore;

internal sealed class CreateTenantUserHandler(
    UsernameRules usernames,
    IProvisioningPipeline provisioning,
    AuthProtection protection,
    AuthDb db,
    IOptions<ExternalUserOptions> options,
    TimeProvider clock,
    IPasswordHasher<User> hasher,
    IEnumerable<IEnterpriseProvisioningPolicy> enterprise,
    InvitationRegistry invitations)
{
    internal async Task<AuthResult<UserResponse>> HandleAsync(CreateTenantUserRequest input, OperationContext client)
    {
        var session = client.Administrator!;
        var tenant = db.Current!;
        if (!tenant.AllowPassword && input.Password != null)
            return new(403, null);

        var classification = UserClassification.Resolve(input.IsExternal, input.ExternalType, options.Value.Types);
        if (classification == null)
            return new(400, null);

        User? user;
        if (input.Password == null)
        {
            var email = AccountEmail.Normalize(input.Email);
            if (email == null || string.IsNullOrWhiteSpace(input.Name) || input.Name.Length > 200 ||
                !enterprise.SelectMany(p => p.FirstLoginDomains).Any(domain =>
                    email.EndsWith("@" + domain, StringComparison.OrdinalIgnoreCase))) return new(400, null);
            user = new User
            {
                TenantId = tenant.Id, Email = email, Name = input.Name.Trim(), CreatedByPlatformAdminId = session.AdminId,
                IsExternal = classification.IsExternal, ExternalType = classification.ExternalType
            };
        }
        else
        {
            if (await protection.CheckNewPasswordAsync(input.Password, client.Cancellation) is { } rejected)
                return rejected.As<UserResponse>();
            var credentials = new SignUpRequest(input.Email, input.Password, input.Name);
            user = UserRegistration.CreateUser(credentials, tenant.Id, clock.GetUtcNow(), hasher, session.AdminId, classification);
            if (user == null) return new(400, null);
        }

        if (await usernames.ApplyAsync(user, input.Username, input.DisplayUsername, true, client.Cancellation) is { } error)
            return error.As<UserResponse>();
        if (await invitations.ReservedAsync(user.Email, client.Cancellation)) return new(409, null);
        try
        {
            return await provisioning.RunAsync<UserResponse>(new(tenant.Id, ProvisioningSource.Admin, user.Email, user.Name),
                null, async name =>
                {
                    user.Name = name;
                    db.Users.Add(user);
                    await db.SaveChangesAsync(client.Cancellation);
                    return (user.Id, new AuthResult<UserResponse>(201, ProfileMapping.Profile(user)));
                }, client.Cancellation);
        }
        catch (DbUpdateException ex) when (ex.IsUniqueConflict())
        {
            if (user.Username != null && await usernames.TakenAsync(user.Username, user.Id, client.Cancellation))
                return UsernameRules.Taken.As<UserResponse>();
            return new(409, null);
        }
    }
}
