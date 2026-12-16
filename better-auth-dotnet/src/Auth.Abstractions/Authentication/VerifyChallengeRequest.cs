namespace Auth.Abstractions;

/// <summary>MFA challenge proof.</summary>
public sealed record VerifyChallengeRequest(string? Challenge, string? Code, bool TrustDevice = false,
    string? Method = null, bool DisableSession = false)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(VerifyChallengeRequest);
}
