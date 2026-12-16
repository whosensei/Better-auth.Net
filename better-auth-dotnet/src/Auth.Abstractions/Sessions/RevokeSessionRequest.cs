namespace Auth.Abstractions;

/// <summary>Current user session to revoke.</summary>
public sealed record RevokeSessionRequest(Guid SessionId);
