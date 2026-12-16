namespace Auth.Abstractions;

/// <summary>Update only the supplied policy groups. Omitted groups remain unchanged.</summary>
public sealed record PolicyUpdate(TenantPasswordPolicy? PasswordPolicy = null, RateLimitPolicy? RateLimits = null,
    SessionLimits? Sessions = null, FactorPolicy? Factors = null, PasswordScreening? Screening = null);
