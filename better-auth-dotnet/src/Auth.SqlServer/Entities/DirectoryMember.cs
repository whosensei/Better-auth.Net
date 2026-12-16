namespace Auth.SqlServer;

internal sealed class DirectoryMember : ITenantRow
{
    public Guid TenantId { get; init; }
    public required string Directory { get; init; }
    public Guid GroupId { get; init; }
    public Guid UserId { get; init; }
}
