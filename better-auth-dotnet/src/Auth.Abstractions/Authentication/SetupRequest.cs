namespace Auth.Abstractions;

/// <summary>MFA enrollment or removal proof.</summary>
public sealed record SetupRequest(string? CurrentPassword, string Method = "totp")
{
    /// <inheritdoc/>
    public override string ToString() => nameof(SetupRequest);
}
