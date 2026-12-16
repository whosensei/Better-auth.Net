namespace Auth.Abstractions;

/// <summary>Current identity and session.</summary>
public sealed record CurrentSession(UserResponse User, SessionResponse Session);
