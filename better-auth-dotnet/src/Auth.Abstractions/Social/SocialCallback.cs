namespace Auth.Abstractions;

/// <summary>Single-use provider response.</summary>
public sealed record SocialCallback(string? State, string? Code)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(SocialCallback);
}
