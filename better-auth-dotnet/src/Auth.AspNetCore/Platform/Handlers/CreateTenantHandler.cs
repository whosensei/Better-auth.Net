using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;
using Auth.Core;

namespace Auth.AspNetCore;

internal sealed class CreateTenantHandler(
    AuthDb db,
    TimeProvider clock,
    IEnumerable<ICredentialEmailSender> senders)
{
    internal async Task<AuthResult<CreatedTenant>> HandleAsync(CreateTenantRequest input, OperationContext client)
    {
        var session = client.Administrator!;
        if ((input.RegistrationMode != null && !RegistrationMode.IsValid(input.RegistrationMode)) ||
            (input.RegistrationMode == RegistrationMode.InvitationOnly && !senders.Any()))
            return new(400, null);

        var domain = client.Domain;
        var slug = TenantHost.Resolve(input.Slug + "." + domain, domain);
        if (slug == null)
            return new(400, null);
        var tenant = new Tenant
        {
            Slug = slug, Active = true, AllowPassword = true, AllowRegistration = input.RegistrationMode == null
                ? input.AllowRegistration : input.RegistrationMode == RegistrationMode.Public,
            InvitationOnly = input.RegistrationMode == RegistrationMode.InvitationOnly
        };
        db.Tenants.Add(tenant);
        db.TenantCreations.Add(new TenantCreation
        {
            TenantId = tenant.Id, AdminId = session.AdminId, CreatedAt = clock.GetUtcNow()
        });
        try
        {
            await db.SaveChangesAsync(client.Cancellation);
        }
        catch (DbUpdateException ex) when (ex.IsUniqueConflict())
        {
            return new(409, null);
        }
        return new(201, new CreatedTenant(tenant.Id, tenant.Slug, tenant.AllowRegistration));
    }
}
