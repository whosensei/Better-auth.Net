namespace Auth.Abstractions;

/// <summary>Invitation metadata. The secret is delivered only by email.</summary>
public sealed record InvitationDetails(Guid Id, string Email, string? ExternalType, DateTimeOffset ExpiresAt,
    string Status = "pending");
