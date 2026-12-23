using Auth.Core;
using Auth.SqlServer;

namespace Auth.AspNetCore;

internal static class TenantPolicyMapper
{
    internal static TenantSettings Read(Tenant t, IEnumerable<IEnterpriseProvisioningPolicy> enterprise) => new(t.Id, t.Slug, t.Active, t.AllowPassword,
        RegistrationMode.Resolve(t.AllowRegistration, t.InvitationOnly),
        t.GoogleEnabled, t.MicrosoftEnabled, t.RequireMfa, t.AllowTotp, t.AllowEmailOtp,
        new(t.PasswordLifetimeSeconds, t.FailureLimit, t.FailureWindowMinutes, t.LockDurationMinutes),
        new(t.RequestLimit, t.SensitiveRequestLimit, t.DeliveryLimit, t.RequestWindowSeconds),
        new(t.SessionLifetimeMinutes, t.MaximumSessionMinutes, t.AccessTokenMinutes, t.SlidingExpiration, t.RenewalIntervalMinutes),
        new(t.TrustedDeviceMinutes, t.AllowRecoveryCodes), new(t.CheckPwnedPasswords), t.GenericOAuthEnabled)
    {
        FirstLoginSsoDomains = enterprise.SelectMany(p => p.FirstLoginDomains).Distinct(StringComparer.OrdinalIgnoreCase).ToArray()
    };

    internal static void Apply(Tenant tenant, PolicyUpdate update)
    {
        if (update.PasswordPolicy is { } passwords)
        {
            tenant.PasswordLifetimeSeconds = passwords.PasswordLifetimeSeconds;
            tenant.FailureLimit = passwords.FailureLimit;
            tenant.FailureWindowMinutes = passwords.FailureWindowMinutes;
            tenant.LockDurationMinutes = passwords.LockDurationMinutes;
        }
        if (update.RateLimits is { } limits)
        {
            tenant.RequestLimit = limits.RequestLimit;
            tenant.SensitiveRequestLimit = limits.SensitiveRequestLimit;
            tenant.DeliveryLimit = limits.DeliveryLimit;
            tenant.RequestWindowSeconds = limits.RequestWindowSeconds;
        }
        if (update.Sessions is { } sessions)
        {
            tenant.SessionLifetimeMinutes = sessions.LifetimeMinutes;
            tenant.MaximumSessionMinutes = sessions.MaximumLifetimeMinutes;
            tenant.AccessTokenMinutes = sessions.AccessTokenMinutes;
            tenant.SlidingExpiration = sessions.SlidingExpiration;
            tenant.RenewalIntervalMinutes = sessions.RenewalIntervalMinutes;
        }
        if (update.Factors is { } factors)
        {
            tenant.TrustedDeviceMinutes = factors.TrustedDeviceMinutes;
            tenant.AllowRecoveryCodes = factors.AllowRecoveryCodes;
        }
        if (update.Screening is { } screening)
            tenant.CheckPwnedPasswords = screening.CheckPwnedPasswords;
    }
}
