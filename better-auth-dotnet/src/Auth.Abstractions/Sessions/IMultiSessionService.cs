namespace Auth.Abstractions;

/// <summary>Accounts held by this client on the bound tenant.</summary>
public interface IMultiSessionService
{
    /// <summary>List valid sessions held on this device.</summary>
    Task<AuthResult<IReadOnlyList<CurrentSession>>> ListDeviceSessionsAsync(CancellationToken cancellation = default);

    /// <summary>Activate a held session without extending its lifetime.</summary>
    Task<AuthResult<CurrentSession>> SetActiveSessionAsync(DeviceSessionRequest request, CancellationToken cancellation = default);

    /// <summary>Revoke a held session and select a replacement if it was active.</summary>
    Task<AuthResult<Confirmation>> RevokeDeviceSessionAsync(DeviceSessionRequest request, CancellationToken cancellation = default);
}

/// <summary>Public identifier of a session held by this client.</summary>
public sealed record DeviceSessionRequest(Guid SessionId);
