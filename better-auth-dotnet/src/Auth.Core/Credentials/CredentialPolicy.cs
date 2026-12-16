namespace Auth.Core.Credentials;

/// <summary>Tenant-specific email confirmation and one-time code settings.</summary>
public sealed record CredentialPolicy(bool RequireVerifiedEmail = false)
{
    /// <summary>Validity window for password reset codes.</summary>
    public TimeSpan ResetLifetime { get; init; } = TimeSpan.FromMinutes(30);

    /// <summary>Validity window for verification and change-of-address codes.</summary>
    public TimeSpan VerificationLifetime { get; init; } = TimeSpan.FromHours(1);

    /// <summary>Calculates expiration using the caller's testable clock.</summary>
    public DateTimeOffset ExpiresAt(CredentialPurpose purpose, DateTimeOffset now)
    {
        var lifetime = purpose is CredentialPurpose.ResetPassword or CredentialPurpose.DeleteAccount ? ResetLifetime : VerificationLifetime;
        if (lifetime <= TimeSpan.Zero)
            throw new InvalidOperationException("Credential lifetimes must be positive.");
        return now.Add(lifetime);
    }

    /// <summary>Shared limits for newly chosen passwords.</summary>
    public static bool AcceptsPassword(string? password) => password is { Length: >= 8 and <= 128 };
}
