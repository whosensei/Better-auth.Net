namespace Auth.Abstractions;

/// <summary>Delegated OAuth access for the signed-in user's linked provider account.</summary>
public interface IProviderTokenService
{
    /// <summary>Return the current provider access token, refreshing it near expiry.</summary>
    Task<AuthResult<ProviderAccessToken>> GetAccessTokenAsync(ProviderTokenRequest request, CancellationToken cancellation = default);

    /// <summary>Request fresh access from the provider using the stored refresh credential.</summary>
    Task<AuthResult<ProviderAccessToken>> RefreshAsync(ProviderTokenRequest request, CancellationToken cancellation = default);
}
