namespace Auth.Abstractions;

/// <summary>Password rotation and failed verification limits.</summary>
public sealed record TenantPasswordPolicy(int? PasswordLifetimeSeconds, int FailureLimit,
    int FailureWindowMinutes, int LockDurationMinutes);
