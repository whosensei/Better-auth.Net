namespace Auth.Abstractions;

/// <summary>Single-use provider response.</summary>
public sealed record SocialCallback(string? State, string? Code = null, string? IdToken = null, string? Issuer = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(SocialCallback);
}
