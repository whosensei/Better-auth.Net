namespace Auth.Abstractions;

/// <summary>Address and category assigned by the inviting administrator.</summary>
public sealed record InviteUserRequest(string? Email, bool IsExternal = false, string? ExternalType = null);
