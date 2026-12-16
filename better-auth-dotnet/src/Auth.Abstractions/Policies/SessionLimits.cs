namespace Auth.Abstractions;

/// <summary>Supply all three durations or leave all null to inherit the host policy.</summary>
public sealed record SessionLimits(int? LifetimeMinutes = null, int? MaximumLifetimeMinutes = null,
    int? AccessTokenMinutes = null);
