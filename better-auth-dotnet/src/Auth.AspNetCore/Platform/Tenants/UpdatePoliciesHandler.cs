using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class UpdatePoliciesHandler(
    AuthDb db, AuditSubject audit,
    AuthProtection protection,
    IEnumerable<IEnterpriseProvisioningPolicy> enterprise,
    IEnumerable<ITwoFactorGate> gates,
    IEnumerable<ICredentialEmailSender> senders)
{
    internal async Task<AuthResult<TenantSettings>> HandleAsync(PolicyUpdate input, CancellationToken cancellation)
    {
        if (input == new PolicyUpdate() ||
            !PolicyValidation.Accepts(input, protection.SupportsPasswordPolicy, gates.Any(), senders.Any()))
            return new(400, null);

        TenantPolicyMapper.Apply(db.Current!, input);
        try
        {
            audit.CapturePolicy(db);
            await db.SaveChangesAsync(cancellation);
            return new(200, TenantPolicyMapper.Read(db.Current!, enterprise));
        }
        catch (DbUpdateConcurrencyException) { return new(409, null); }
    }
}
