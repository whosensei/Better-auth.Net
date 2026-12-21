using System.Text.Json.Serialization;

namespace Auth.Abstractions;

/// <summary>A session is issued only on completed authentication. Treat enrollment material as secret.</summary>
public sealed record SignInOutcome(UserResponse? User = null, bool VerificationRequired = false,
    bool TwoFactorRequired = false, string? Challenge = null, string? Operation = null, string? Method = null,
    DateTimeOffset? ExpiresAt = null, IEnumerable<string>? TwoFactorMethods = null, bool CanRecover = false,
    bool CanTrustDevice = false, string? Secret = null, string? QrCode = null,
    string? TotpUri = null, int TotpDigits = 6, int EmailDigits = 6, bool Linked = false, bool SocialVerificationRequired = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string[]? RecoveryCodes = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? Redirect = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Url = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(SignInOutcome);
}
