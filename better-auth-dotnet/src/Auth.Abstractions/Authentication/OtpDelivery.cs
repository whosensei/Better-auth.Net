namespace Auth.Abstractions;

/// <summary>Email challenge delivery confirmation.</summary>
public sealed record OtpDelivery(bool Sent, DateTimeOffset? ExpiresAt);
