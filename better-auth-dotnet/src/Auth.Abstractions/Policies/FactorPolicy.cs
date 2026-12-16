namespace Auth.Abstractions;

/// <summary>Zero disables device trust. Null fields inherit host defaults.</summary>
public sealed record FactorPolicy(int? TrustedDeviceMinutes = null, bool? AllowRecoveryCodes = null);
