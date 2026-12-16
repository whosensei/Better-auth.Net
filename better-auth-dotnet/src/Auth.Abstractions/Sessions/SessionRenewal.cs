namespace Auth.Abstractions;

/// <summary>New cookie expiration.</summary>
public sealed record SessionRenewal(DateTimeOffset ExpiresAt);
