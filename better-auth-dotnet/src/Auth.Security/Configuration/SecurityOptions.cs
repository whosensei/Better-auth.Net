using Microsoft.Extensions.Configuration;

namespace Auth.Security;

/// <summary>Application-owned security policies.</summary>
public sealed class SecurityOptions
{
    /// <summary>Read host request budgets, screening and the independent platform policy.</summary>
    public void UseConfiguration(IConfiguration section)
    {
        var defaults = section.GetSection("Defaults");
        var policy = new SecurityPolicy();
        var shared = policy with
        {
            RequestLimit = defaults.GetValue("RequestLimit", policy.RequestLimit),
            SensitiveRequestLimit = defaults.GetValue("SensitiveRequestLimit", policy.SensitiveRequestLimit),
            DeliveryLimit = defaults.GetValue("DeliveryLimit", policy.DeliveryLimit),
            RequestWindow = defaults.GetValue("RequestWindow", policy.RequestWindow),
            CheckPwnedPasswords = defaults.GetValue("CheckPwnedPasswords", false)
        };
        ForTenant = (_, _) => shared;
        Platform = section.GetSection("Platform").Get<SecurityPolicy>() ?? new();
    }

    /// <summary>Resolve a policy from a verified tenant ID and slug.</summary>
    public Func<Guid, string, SecurityPolicy> ForTenant { get; set; } = (_, _) => new();
    /// <summary>Independent policy for platform sign-in and administrative bootstrap.</summary>
    public SecurityPolicy Platform { get; set; } = new();
}
