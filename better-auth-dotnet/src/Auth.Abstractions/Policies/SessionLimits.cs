namespace Auth.Abstractions;

/// <summary>Supply the three lifetimes with optional sliding overrides or leave all fields null to inherit host policy.</summary>
public sealed record SessionLimits(int? LifetimeMinutes = null, int? MaximumLifetimeMinutes = null,
    int? AccessTokenMinutes = null, bool? SlidingExpiration = null, int? RenewalIntervalMinutes = null);
