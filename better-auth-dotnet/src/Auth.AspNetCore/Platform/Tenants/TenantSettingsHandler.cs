using Auth.Core;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class TenantSettingsHandler(
    AuthDb db, AuditSubject audit,
    AuthProtection protection,
    IEnumerable<ISignInPolicy> providers,
    IEnumerable<IEnterpriseProvisioningPolicy> enterprise,
    IEnumerable<ITwoFactorGate> gates,
    IEnumerable<ICredentialEmailSender> senders,
    TimeProvider clock)
{
    internal async Task<AuthResult<TenantSettings>> UpdateAsync(TenantSettingsRequest input, CancellationToken cancellation)
    {
        if (!RegistrationMode.IsValid(input.RegistrationMode) || input.AllowPassword == null)
            return new(400, null);

        var update = new PolicyUpdate(input.PasswordPolicy, input.RateLimits, input.Sessions, input.Factors, input.Screening);
        if (!PolicyValidation.Accepts(update, protection.SupportsPasswordPolicy, gates.Any(), senders.Any()))
            return new(400, null);

        var configured = providers.SelectMany(p => p.ConfiguredNames).ToHashSet();
        var google = configured.Contains("google");
        var microsoft = configured.Contains("microsoft");
        var generic = configured.Any(name => name is not ("google" or "microsoft"));
        if ((input.GenericOAuthEnabled == true && !generic) ||
            (input.GoogleEnabled == true && !google) || (input.MicrosoftEnabled == true && !microsoft) ||
            (!input.AllowPassword.Value && !(google && input.GoogleEnabled != false) &&
                !(microsoft && input.MicrosoftEnabled != false) && !(generic && input.GenericOAuthEnabled != false) &&
                !enterprise.Any(p => p.FirstLoginDomains.Any())))
            return new(400, null);

        var gate = gates.SingleOrDefault();
        if ((input.AllowEmailOtp == true && !senders.Any()) ||
            (input.RegistrationMode == RegistrationMode.InvitationOnly && !senders.Any()) ||
            (gate == null && (input.RequireMfa == true || input.AllowTotp == true || input.AllowEmailOtp == true)) ||
            (gate != null && !gate.Supports(input.RequireMfa, input.AllowTotp, input.AllowEmailOtp)))
            return new(400, null);

        var tenant = db.Current!;
        TenantPolicyMapper.Apply(tenant, update);
        tenant.AllowRegistration = input.RegistrationMode == RegistrationMode.Public;
        tenant.InvitationOnly = input.RegistrationMode == RegistrationMode.InvitationOnly;
        tenant.AllowPassword = input.AllowPassword.Value;
        tenant.GenericOAuthEnabled = input.GenericOAuthEnabled;
        tenant.GoogleEnabled = input.GoogleEnabled;
        tenant.MicrosoftEnabled = input.MicrosoftEnabled;
        tenant.RequireMfa = input.RequireMfa;
        tenant.AllowTotp = input.AllowTotp;
        tenant.AllowEmailOtp = input.AllowEmailOtp;
        await using var transaction = await db.Database.BeginTransactionAsync(cancellation);
        try
        {
            audit.CapturePolicy(db);
            await db.SaveChangesAsync(cancellation);
            if (input.RegistrationMode == RegistrationMode.AdminOnly)
            {
                var now = clock.GetUtcNow();
                await db.Invitations.Where(i => i.AcceptedAt == null && i.RevokedAt == null)
                    .ExecuteUpdateAsync(set => set.SetProperty(i => i.RevokedAt, now), cancellation);
            }
            await transaction.CommitAsync(cancellation);
            return new(200, TenantPolicyMapper.Read(db.Current!, enterprise));
        }
        catch (DbUpdateConcurrencyException) { return new(409, null); }
    }
}
