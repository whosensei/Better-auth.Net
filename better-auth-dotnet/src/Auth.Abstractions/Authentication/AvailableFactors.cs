namespace Auth.Abstractions;

/// <summary>Methods available on the current account.</summary>
public sealed record AvailableFactors(IEnumerable<string> TwoFactorMethods, bool Required,
    bool HasAuthenticator, bool CanGenerateBackupCodes, bool AllowPasswordless);
