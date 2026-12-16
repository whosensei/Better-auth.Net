namespace Auth.Abstractions;

/// <summary>Public user profile without credentials.</summary>
public sealed record UserResponse(Guid Id, string Email, string Name, bool EmailVerified,
    bool TwoFactorEnabled, bool IsExternal, string? ExternalType, string? Image);
