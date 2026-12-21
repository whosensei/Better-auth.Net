namespace Auth.Abstractions;

/// <summary>Tenant user directory entry.</summary>
public sealed record UserSummary(Guid Id, string Name, string Email, bool EmailVerified, bool IsExternal,
    string? ExternalType, bool TwoFactorEnabled, bool Suspended, DateTimeOffset? SuspendedUntil,
    string? SuspensionReason, string? Image, string? Username = null, string? DisplayUsername = null);
