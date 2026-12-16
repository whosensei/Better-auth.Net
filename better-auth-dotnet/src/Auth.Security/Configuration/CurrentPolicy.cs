using Auth.Core.Security;
using Microsoft.Extensions.Options;

namespace Auth.Security;

internal sealed class CurrentPolicy(ISecurityStore db, IOptionsSnapshot<SecurityOptions> options)
{
    // Endpoint arguments are resolved before the tenant filter runs.
    private SecurityPolicy? current;
    internal SecurityPolicy Value => current ??= Resolve();

    internal SecurityPolicy Platform
    {
        get
        {
            var policy = options.Value.Platform;
            policy.Validate();
            return policy;
        }
    }

    private SecurityPolicy Resolve()
    {
        var tenant = db.Current;
        var config = options.Value;
        var policy = tenant == null ? config.Platform : config.ForTenant(tenant.Id, tenant.Slug);
        if (tenant != null)
        {
            policy = policy with
            {
                RequestLimit = tenant.RequestLimit ?? policy.RequestLimit,
                SensitiveRequestLimit = tenant.SensitiveRequestLimit ?? policy.SensitiveRequestLimit,
                DeliveryLimit = tenant.DeliveryLimit ?? policy.DeliveryLimit,
                RequestWindow = tenant.RequestWindowSeconds is int window ? TimeSpan.FromSeconds(window) : policy.RequestWindow,
                CheckPwnedPasswords = tenant.CheckPwnedPasswords ?? policy.CheckPwnedPasswords,
                PasswordLifetime = tenant.PasswordLifetimeSeconds is int seconds ? TimeSpan.FromSeconds(seconds) : null,
                FailureLimit = tenant.FailureLimit,
                FailureWindow = TimeSpan.FromMinutes(tenant.FailureWindowMinutes),
                LockDuration = TimeSpan.FromMinutes(tenant.LockDurationMinutes)
            };
        }
        policy.Validate();
        return policy;
    }
}
