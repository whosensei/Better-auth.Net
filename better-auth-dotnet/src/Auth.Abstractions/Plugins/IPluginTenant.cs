namespace Auth.Abstractions.Plugins;

/// <summary>Tenant settings resolved inside the authorized operation.</summary>
public interface IPluginTenant
{
    /// <summary>Bound tenant ID.</summary>
    Guid Id { get; }
    /// <summary>Bound tenant slug.</summary>
    string Slug { get; }
    /// <summary>Local password sign-in policy.</summary>
    bool AllowPassword { get; }
    /// <summary>Mailbox verification policy.</summary>
    bool RequireVerifiedEmail { get; }
    /// <summary>Tenant-specific MFA overrides.</summary>
    FactorOverrides Factors { get; }
    /// <summary>Whether the configured provider is allowed.</summary>
    bool ProviderEnabled(string provider);
}

/// <summary>Null settings inherit the application policy.</summary>
public sealed record FactorOverrides(bool? RequireMfa, bool? AllowTotp, bool? AllowEmailOtp,
    bool? AllowRecoveryCodes, int? TrustedDeviceMinutes);

/// <summary>Optional primary login capabilities for session and policy validation.</summary>
public interface ISignInPolicy
{
    /// <summary>Configured provider identifiers.</summary>
    IEnumerable<string> ConfiguredNames { get; }
    /// <summary>Whether this provider requires local MFA.</summary>
    bool RequiresMfa(string configurationHash);
    /// <summary>Authentication method for an enabled configuration without an additional factor.</summary>
    string AuthenticationMethod(string configurationHash) => "federated";
    /// <summary>Currently enabled configuration fingerprints.</summary>
    IEnumerable<string> EnabledHashes { get; }
}

/// <summary>Explicit directory assignment for a federated sign-in method.</summary>
public interface IDirectorySignInPolicy
{
    /// <summary>Return the directory required by this sign-in configuration.</summary>
    string? DirectoryFor(string configurationHash);
}

/// <summary>Optional second-factor policy applied before granting access.</summary>
public interface ITwoFactorGate
{
    /// <summary>Validate proposed tenant settings.</summary>
    bool Supports(bool? required, bool? totp, bool? email);
    /// <summary>Whether the tenant requires enrollment.</summary>
    bool Required { get; }
    /// <summary>Whether enrollment requires a verified address.</summary>
    bool RequiresVerifiedEmail { get; }
    /// <summary>Return a challenge or allow normal session issuance for an eligible trusted device.</summary>
    Task<AuthResult<SignInOutcome>?> ChallengeAsync(PluginUser user, IPluginState client, string? socialProvider);
}
