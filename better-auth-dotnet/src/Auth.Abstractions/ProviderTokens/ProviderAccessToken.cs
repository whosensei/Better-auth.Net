namespace Auth.Abstractions;

/// <summary>Delegated API access. The provider refresh credential stays on the server.</summary>
public sealed record ProviderAccessToken(string ProviderId, string AccessToken,
    DateTimeOffset? AccessTokenExpiresAt, IReadOnlyList<string> Scopes)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(ProviderAccessToken);
}
