namespace Auth.Abstractions;

/// <summary>Exchange local sessions and rotate application JWT credentials only.</summary>
public interface IApplicationTokenService
{
    /// <summary>Exchange a local session for application credentials.</summary>
    Task<AuthResult<TokenPair>> ExchangeAsync(CancellationToken cancellation = default);

    /// <summary>Rotate local application credentials.</summary>
    Task<AuthResult<TokenPair>> RefreshAsync(RefreshTokenRequest input, CancellationToken cancellation = default);
}
