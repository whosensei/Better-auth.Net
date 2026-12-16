namespace Auth.Security;

/// <summary>Per-tenant limits for the authentication endpoints. Time windows start on the first attempt.</summary>
public sealed record SecurityPolicy
{
    /// <summary>All authentication requests from one client address per window.</summary>
    public int RequestLimit { get; init; } = 300;
    /// <summary>Per-route limit for sensitive operations from one client address.</summary>
    public int SensitiveRequestLimit { get; init; } = 30;
    /// <summary>Password reset and mailbox verification requests per destination and route.</summary>
    public int DeliveryLimit { get; init; } = 3;
    /// <summary>Period for request and delivery limits.</summary>
    public TimeSpan RequestWindow { get; init; } = TimeSpan.FromMinutes(1);
    /// <summary>Maximum password age. Null disables expiration.</summary>
    public TimeSpan? PasswordLifetime { get; init; }

    internal bool IsExpired(DateTimeOffset changedAt, DateTimeOffset now) =>
        PasswordLifetime is { } lifetime && now - changedAt >= lifetime;

    /// <summary>Unsuccessful password checks before blocking further attempts.</summary>
    public int FailureLimit { get; init; } = 5;
    /// <summary>Interval over which to count failed password checks.</summary>
    public TimeSpan FailureWindow { get; init; } = TimeSpan.FromMinutes(10);
    /// <summary>How long to block password attempts after reaching the limit.</summary>
    public TimeSpan LockDuration { get; init; } = TimeSpan.FromMinutes(15);
    /// <summary>Also check new passwords against the Pwned Passwords range API. Fail closed if unavailable.</summary>
    public bool CheckPwnedPasswords { get; init; }
    /// <summary>Additional SHA-256 digests of UTF-8 passwords, as uppercase hexadecimal strings.</summary>
    public IReadOnlySet<string> BlockedPasswordHashes { get; init; } = new HashSet<string>();

    internal void Validate()
    {
        if (PasswordLifetime is { } lifetime && lifetime < TimeSpan.FromSeconds(1))
            throw new InvalidOperationException("Password lifetime must be at least one second or omitted.");
        static bool Invalid(TimeSpan value) => value < TimeSpan.FromSeconds(1) || value > TimeSpan.FromDays(30);
        if (RequestLimit < 1 || SensitiveRequestLimit < 1 || DeliveryLimit < 1 || FailureLimit < 1 ||
            Invalid(RequestWindow) || Invalid(FailureWindow) || Invalid(LockDuration))
            throw new InvalidOperationException("Security limits must be positive and windows between one second and 30 days.");
    }
}
