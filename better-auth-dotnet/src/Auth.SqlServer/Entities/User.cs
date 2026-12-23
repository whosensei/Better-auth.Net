namespace Auth.SqlServer;

internal sealed class User : ITenantRow
{
    public byte[] ProfileVersion { get; private set; } = [];
    public Guid TenantId { get; init; }
    public Guid Id { get; init; } = Guid.NewGuid();
    public required string Email { get; set; }
    public DateTimeOffset? SuspendedUntil { get; set; }
    public string? SuspensionReason { get; set; }
    public bool TwoFactorEnabled { get; set; }
    public Guid DeviceTrustVersion { get; set; }
    public string? Username { get; set; }
    public string? DisplayUsername { get; set; }
    public string? PhoneNumber { get; set; }
    public bool EmailVerified { get; set; }
    public Guid CredentialVersion { get; set; }
    public string? Image { get; set; }
    public required string Name { get; set; }
    public DateTimeOffset PasswordChangedAt { get; set; }
    public string PasswordHash { get; set; } = "";
    public Guid? CreatedByPlatformAdminId { get; init; }
    public bool IsExternal { get; init; }
    public string? ExternalType { get; init; }
}
