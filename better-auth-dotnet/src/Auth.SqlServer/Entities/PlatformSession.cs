namespace Auth.SqlServer;

internal sealed class PlatformSession
{
    public required string TokenHash { get; init; }
    public Guid AdminId { get; init; }
    public DateTimeOffset ExpiresAt { get; init; }
}
