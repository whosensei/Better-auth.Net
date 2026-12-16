namespace Auth.SqlServer;

internal sealed class PlatformAdmin
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public required string Email { get; init; }
    public DateTimeOffset PasswordChangedAt { get; set; }
    public string PasswordHash { get; set; } = "";
}
