namespace Auth.Abstractions;

/// <summary>Subject-checked provider profile. Contains no OAuth credentials.</summary>
public sealed record ProviderProfile(Guid AccountId, string ProviderId, string? Name, string? Email,
    bool EmailVerified, string? Image);
