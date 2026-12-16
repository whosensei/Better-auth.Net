namespace Auth.SqlServer;

internal sealed class SecurityCounter
{
    public required string Scope { get; init; }
    public required string Bucket { get; init; }
    public int Attempts { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public Guid Generation { get; set; }
}
