namespace Auth.Abstractions;

/// <summary>Full sign-in settings with optional policy group replacements.</summary>
public sealed record TenantSettingsRequest(string RegistrationMode, bool? AllowPassword,
    bool? GoogleEnabled = null, bool? MicrosoftEnabled = null, bool? RequireMfa = null,
    bool? AllowTotp = null, bool? AllowEmailOtp = null, TenantPasswordPolicy? PasswordPolicy = null,
    RateLimitPolicy? RateLimits = null, SessionLimits? Sessions = null, FactorPolicy? Factors = null,
    PasswordScreening? Screening = null, bool? GenericOAuthEnabled = null);
