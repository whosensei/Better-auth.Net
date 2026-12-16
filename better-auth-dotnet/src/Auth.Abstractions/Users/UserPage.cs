namespace Auth.Abstractions;

/// <summary>Filtered directory page.</summary>
public sealed record UserPage(IReadOnlyList<UserSummary> Users, int Total, int Offset, int Limit);
