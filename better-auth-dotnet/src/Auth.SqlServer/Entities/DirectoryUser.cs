namespace Auth.SqlServer;

internal sealed class DirectoryUser : ITenantRow
{
    public Guid TenantId { get; init; }
    public required string Directory { get; init; }
    public Guid UserId { get; init; }
    public User User { get; init; } = null!;
    public bool Deleted { get; set; }
    public bool ManagesProfile { get; init; }
    public bool CreatedAccount { get; init; }
    public required string Email { get; set; }
    public required string DisplayName { get; set; }
    public string? ExternalId { get; set; }
    public string? EmployeeNumber { get; set; }
    public string? CostCenter { get; set; }
    public string? Organization { get; set; }
    public string? Division { get; set; }
    public string? Department { get; set; }
    public string? GivenName { get; set; }
    public string? FamilyName { get; set; }
    public string? AttributesJson { get; set; }
    public string? Title { get; set; }
    public string? UserType { get; set; }
    public string? Locale { get; set; }
    public string? PreferredLanguage { get; set; }
    public string? Timezone { get; set; }
    public Guid? Manager { get; set; }
    public bool Active { get; set; }
    public DateTimeOffset Created { get; init; }
    public DateTimeOffset Modified { get; set; }
    public byte[] Version { get; private set; } = [];
}
