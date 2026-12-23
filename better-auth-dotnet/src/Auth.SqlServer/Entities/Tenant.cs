namespace Auth.SqlServer;

internal sealed class Tenant
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public required string Slug { get; init; }
    public bool Active { get; set; }
    public bool AllowRegistration { get; set; }
    public bool InvitationOnly { get; set; }
    public bool? GenericOAuthEnabled { get; set; }
    public bool? GoogleEnabled { get; set; }
    public bool? MicrosoftEnabled { get; set; }
    public bool? RequireMfa { get; set; }
    public bool? AllowTotp { get; set; }
    public bool? AllowEmailOtp { get; set; }
    public int? RequestLimit { get; set; }
    public int? SensitiveRequestLimit { get; set; }
    public int? DeliveryLimit { get; set; }
    public int? RequestWindowSeconds { get; set; }
    public bool? CheckPwnedPasswords { get; set; }
    public int? SessionLifetimeMinutes { get; set; }
    public int? MaximumSessionMinutes { get; set; }
    public bool? SlidingExpiration { get; set; }
    public int? RenewalIntervalMinutes { get; set; }
    public int? AccessTokenMinutes { get; set; }
    public int? TrustedDeviceMinutes { get; set; }
    public bool? AllowRecoveryCodes { get; set; }
    public int? PasswordLifetimeSeconds { get; set; }
    public int FailureLimit { get; set; } = 5;
    public int FailureWindowMinutes { get; set; } = 10;
    public int LockDurationMinutes { get; set; } = 15;
    [System.Text.Json.Serialization.JsonInclude]
    public byte[] Version { get; private set; } = [];
    public bool AllowPassword { get; set; }
}
