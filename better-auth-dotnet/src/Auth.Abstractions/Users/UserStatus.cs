namespace Auth.Abstractions;

/// <summary>Updated user status and revoked session count.</summary>
public sealed record UserStatus(Guid Id, bool Suspended, int Revoked);
