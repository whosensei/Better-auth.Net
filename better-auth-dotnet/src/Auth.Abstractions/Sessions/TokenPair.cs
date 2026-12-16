namespace Auth.Abstractions;

/// <summary>Application JWT and its local rotating refresh credential.</summary>
public sealed record TokenPair(string TokenType, string AccessToken, string RefreshToken,
    DateTimeOffset ExpiresAt, DateTimeOffset RefreshExpiresAt)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(TokenPair);
}
