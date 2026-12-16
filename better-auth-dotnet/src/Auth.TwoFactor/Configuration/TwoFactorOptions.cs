namespace Auth.TwoFactor;

/// <summary>Host configuration for the optional tenant MFA plugin.</summary>
public sealed class TwoFactorOptions
{
    /// <summary>Application name displayed by authenticator apps together with the tenant slug.</summary>
    public string Issuer { get; set; } = "Auth";

    /// <summary>Resolve settings for a tenant after the host name has been validated.</summary>
    public Func<Guid, string, TwoFactorPolicy> ForTenant { get; set; } = (_, _) => new();
}
