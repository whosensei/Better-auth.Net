namespace Auth.Abstractions;

/// <summary>Stored administrator-visible settings. Null overrides inherit host defaults.</summary>
public sealed record TenantSettings(Guid Id, string Slug, bool Active, bool AllowPassword, string RegistrationMode,
    bool? GoogleEnabled, bool? MicrosoftEnabled, bool? RequireMfa, bool? AllowTotp, bool? AllowEmailOtp,
    TenantPasswordPolicy PasswordPolicy, RateLimitPolicy RateLimits, SessionLimits Sessions,
    FactorPolicy Factors, PasswordScreening Screening, bool? GenericOAuthEnabled = null)
{
    /// <summary>Domains where an administrator may provision users without a password.</summary>
    public string[] FirstLoginSsoDomains { get; init; } = [];
}
