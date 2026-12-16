namespace Auth.Abstractions;

/// <summary>Safe session metadata.</summary>
public sealed record SessionResponse(Guid Id, Guid UserId, bool IsCurrent, string? UserAgent,
    DateTimeOffset? CreatedAt, DateTimeOffset? LastSeenAt, DateTimeOffset ExpiresAt, Guid? ImpersonatedBy = null);
