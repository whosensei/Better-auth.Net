namespace Auth.Abstractions;

/// <summary>Omit duration for indefinite suspension.</summary>
public sealed record SuspensionRequest(string? Reason = null, int? DurationSeconds = null);
