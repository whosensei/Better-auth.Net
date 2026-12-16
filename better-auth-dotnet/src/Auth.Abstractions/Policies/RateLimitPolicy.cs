namespace Auth.Abstractions;

/// <summary>Fixed-window limits. Null fields inherit host defaults.</summary>
public sealed record RateLimitPolicy(int? RequestLimit = null, int? SensitiveRequestLimit = null,
    int? DeliveryLimit = null, int? RequestWindowSeconds = null);
