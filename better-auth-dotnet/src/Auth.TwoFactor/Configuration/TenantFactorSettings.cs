using Microsoft.Extensions.Options;

namespace Auth.TwoFactor;

internal sealed class TenantFactorSettings(IPluginTenant tenant, IOptionsSnapshot<TwoFactorOptions> options,
    IEnumerable<ISignInPolicy> providers)
{
    private TwoFactorPolicy? current;
    internal TwoFactorPolicy Policy => current ??= Resolve();

    internal TwoFactorPolicy Defaults => options.Value.ForTenant(tenant.Id, tenant.Slug);
    internal bool RequiredFor(string? hash) => Policy.Required || hash != null && providers.Any(p => p.RequiresMfa(hash));
    internal string Issuer => $"{options.Value.Issuer} ({tenant.Slug})";

    private TwoFactorPolicy Resolve()
    {
        var overrides = tenant.Factors;
        var defaults = Defaults;
        var policy = defaults with
        {
            AllowRecoveryCodes = overrides.AllowRecoveryCodes ?? defaults.AllowRecoveryCodes,
            DeviceLifetime = overrides.TrustedDeviceMinutes is int minutes ? TimeSpan.FromMinutes(minutes) : defaults.DeviceLifetime,
            Required = overrides.RequireMfa ?? defaults.Required,
            AllowTotp = overrides.AllowTotp ?? defaults.AllowTotp,
            AllowEmail = overrides.AllowEmailOtp ?? defaults.AllowEmail
        };
        policy.Validate();
        return policy;
    }
}
