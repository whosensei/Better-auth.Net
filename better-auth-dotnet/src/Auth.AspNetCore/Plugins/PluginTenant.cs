using Auth.SqlServer;

namespace Auth.AspNetCore;

internal sealed class PluginTenant(AuthDb db, TenantCredentialPolicy credentials) : IPluginTenant
{
    private Tenant Tenant => db.Current ?? throw new InvalidOperationException("A bound tenant is required.");
    public Guid Id => Tenant.Id;
    public string Slug => Tenant.Slug;
    public bool AllowPassword => Tenant.AllowPassword;
    public bool RequireVerifiedEmail => credentials.Current.RequireVerifiedEmail;
    public FactorOverrides Factors => new(Tenant.RequireMfa, Tenant.AllowTotp, Tenant.AllowEmailOtp,
        Tenant.AllowRecoveryCodes, Tenant.TrustedDeviceMinutes);
    public bool ProviderEnabled(string provider) => provider switch
    {
        "google" => Tenant.GoogleEnabled != false,
        "microsoft" => Tenant.MicrosoftEnabled != false,
        _ => Tenant.GenericOAuthEnabled != false
    };
}
