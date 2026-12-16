namespace Auth.SqlServer;

internal sealed class ApiCredential : ITenantRow
{
    public Guid TenantId { get; init; }
    public Guid Id { get; init; }
    public Guid? OrganizationId { get; init; }
    public required string ConfigId { get; init; }
    public Guid? UserId { get; init; }
    public User? User { get; init; }
    public required string KeyHash { get; init; }
    public required string Start { get; init; }
    public required string Name { get; set; }
    public required string[] Permissions { get; set; }
    public bool Enabled { get; set; }
    public DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset? LastUsedAt { get; set; }
    public string? Metadata { get; set; }
    public DateTimeOffset? LastRefillAt { get; set; }
    public int? Remaining { get; set; }
    public DateTimeOffset WindowStart { get; set; }
    public int Requests { get; set; }
    public byte[] Version { get; private set; } = [];
}
