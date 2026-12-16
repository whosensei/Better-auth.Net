namespace Auth.Abstractions;

/// <summary>Local application refresh proof. Never supply an OAuth provider credential.</summary>
[System.Text.Json.Serialization.JsonUnmappedMemberHandling(System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow)]
public sealed record RefreshTokenRequest(string? RefreshToken)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(RefreshTokenRequest);
}
