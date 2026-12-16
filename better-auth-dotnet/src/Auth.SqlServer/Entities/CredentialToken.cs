using Auth.Core.Credentials;

namespace Auth.SqlServer;

internal sealed class CredentialToken : ITenantRow
{
    public Guid TenantId { get; init; }
    public Guid UserId { get; init; }
    public CredentialPurpose Purpose { get; init; }
    public required string TokenHash { get; set; }
    public required string Recipient { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public Guid CredentialVersion { get; set; }
    public User User { get; init; } = null!;
}
