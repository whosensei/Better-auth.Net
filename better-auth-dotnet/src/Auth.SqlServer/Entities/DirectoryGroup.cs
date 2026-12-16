namespace Auth.SqlServer;

internal sealed class DirectoryGroup : ITenantRow
{
    public Guid TenantId { get; init; }
    public required string Directory { get; init; }
    public Guid Id { get; init; }
    public required string DisplayName { get; set; }
    public string? ExternalId { get; set; }
    public DateTimeOffset Created { get; init; }
    public DateTimeOffset Modified { get; set; }
    public byte[] Version { get; private set; } = [];
}
