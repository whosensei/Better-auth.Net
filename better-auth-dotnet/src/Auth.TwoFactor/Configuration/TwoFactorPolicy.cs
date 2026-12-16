namespace Auth.TwoFactor;

/// <summary>Second-factor requirements for a single tenant.</summary>
public sealed record TwoFactorPolicy
{
    /// <summary>Require enrollment before granting any tenant session.</summary>
    public bool Required { get; init; }

    /// <summary>Allow authenticator enrollment and time-based codes.</summary>
    public bool AllowTotp { get; init; } = true;

    /// <summary>Issue and accept single-use recovery codes.</summary>
    public bool AllowRecoveryCodes { get; init; } = true;

    /// <summary>Offer email codes to verified addresses when a sender is configured.</summary>
    public bool AllowEmail { get; init; }

    /// <summary>Use zero to disable remembered devices.</summary>
    public TimeSpan DeviceLifetime { get; init; } = TimeSpan.Zero;

    /// <summary>Time available to complete enrollment or sign-in.</summary>
    public TimeSpan ChallengeLifetime { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Enforce lockout across challenges in addition to the per-challenge limit.</summary>
    public bool AccountLockoutEnabled { get; init; } = true;

    /// <summary>Failed proofs across challenges before the account is temporarily locked.</summary>
    public int AttemptLimit { get; init; } = 5;

    /// <summary>Delay after the failed attempt limit is reached.</summary>
    public TimeSpan LockDuration { get; init; } = TimeSpan.FromMinutes(10);

    /// <summary>Permit management by a recent verified social-only session.</summary>
    public bool AllowPasswordless { get; init; }

    /// <summary>Maximum failed proofs on one challenge, independent of account lockout.</summary>
    public int ChallengeAttemptLimit { get; init; } = 5;

    /// <summary>Number of single-use codes issued together.</summary>
    public int RecoveryCodeCount { get; init; } = 8;

    /// <summary>Length of an emailed numeric code.</summary>
    public int EmailDigits { get; init; } = 6;

    /// <summary>Maximum email code age, always capped at challenge expiry.</summary>
    public TimeSpan EmailLifetime { get; init; } = TimeSpan.FromMinutes(3);

    /// <summary>Authenticator code length.</summary>
    public int TotpDigits { get; init; } = 6;

    /// <summary>Authenticator time step in seconds.</summary>
    public int TotpPeriod { get; init; } = 30;

    /// <summary>Authenticator HMAC algorithm, SHA1, SHA256 or SHA512.</summary>
    public string TotpAlgorithm { get; init; } = "SHA1";

    internal void Validate()
    {
        if (Required && !AllowTotp && !AllowEmail)
            throw new InvalidOperationException("Required MFA needs at least one verification method.");
        if (EmailDigits is < 6 or > 8 || EmailLifetime <= TimeSpan.Zero || EmailLifetime > TimeSpan.FromMinutes(10) ||
            ChallengeAttemptLimit < 1 || RecoveryCodeCount is < 1 or > 100 ||
            TotpDigits is not (6 or 8) || TotpPeriod is < 1 or > 300 || TotpAlgorithm is not ("SHA1" or "SHA256" or "SHA512") ||
            AttemptLimit < 1 || DeviceLifetime < TimeSpan.Zero || LockDuration <= TimeSpan.Zero ||
            ChallengeLifetime <= TimeSpan.Zero || ChallengeLifetime > TimeSpan.FromMinutes(10))
            throw new InvalidOperationException("Invalid second-factor policy.");
    }
}
