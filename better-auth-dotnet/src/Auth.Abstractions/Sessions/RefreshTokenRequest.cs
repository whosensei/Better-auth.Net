namespace Auth.Abstractions;

/// <summary>Local application refresh proof. Never supply an OAuth provider credential.</summary>
[System.Text.Json.Serialization.JsonUnmappedMemberHandling(System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow)]
public sealed record RefreshTokenRequest(string? RefreshToken)
{
    /// <summary>Set false when the containing browser session manages its own renewal.</summary>
    public bool RenewSession { get; init; } = true;

    /// <inheritdoc/>
    public override string ToString() => nameof(RefreshTokenRequest);
}
