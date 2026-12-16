namespace Auth.Abstractions;

/// <summary>Scoped session service operations. The library validates the caller on each call.</summary>
public interface ISessionService
{
    /// <summary>Get session.</summary>
    Task<AuthResult<CurrentSession>> GetSessionAsync(CancellationToken cancellation = default);

    /// <summary>List sessions.</summary>
    Task<AuthResult<IReadOnlyList<SessionResponse>>> ListSessionsAsync(CancellationToken cancellation = default);

    /// <summary>Refresh session.</summary>
    Task<AuthResult<SessionRenewal>> RefreshSessionAsync(CancellationToken cancellation = default);

    /// <summary>Revoke session.</summary>
    Task<AuthResult<Confirmation>> RevokeSessionAsync(RevokeSessionRequest request, CancellationToken cancellation = default);

    /// <summary>Revoke other sessions.</summary>
    Task<AuthResult<Confirmation>> RevokeOtherSessionsAsync(CancellationToken cancellation = default);

    /// <summary>Revoke all sessions.</summary>
    Task<AuthResult<Confirmation>> RevokeAllSessionsAsync(CancellationToken cancellation = default);
}
