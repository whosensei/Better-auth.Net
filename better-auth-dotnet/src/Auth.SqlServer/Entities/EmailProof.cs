namespace Auth.SqlServer;

internal sealed class EmailProof : ITenantRow
{
    public Guid TenantId { get; init; }
    public required string Email { get; init; }
    public required string Kind { get; init; }
    public required string ProtectedCode { get; set; }
    public Guid? OwnerId { get; set; }
    public Guid? CredentialVersion { get; set; }
    public DateTimeOffset IssuedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public int Failures { get; set; }
    public byte[] Version { get; private set; } = [];
}
