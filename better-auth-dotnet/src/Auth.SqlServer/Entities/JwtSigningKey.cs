namespace Auth.SqlServer;

internal sealed class JwtSigningKey : ITenantRow
{
    public Guid TenantId { get; init; }
    public required string Id { get; init; }
    public required string Algorithm { get; init; }
    public required string PublicJwk { get; init; }
    public required string ProtectedPrivateKey { get; init; }
    public DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset RotateAt { get; init; }
    public DateTimeOffset RetireAt { get; init; }
}
