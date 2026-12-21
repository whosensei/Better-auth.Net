namespace Auth.AspNetCore;

internal sealed class MultiSessionService(OperationRunner runner) : IMultiSessionService
{
    public Task<AuthResult<IReadOnlyList<CurrentSession>>> ListDeviceSessionsAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<MultiSession, IReadOnlyList<CurrentSession>>(
            new(Audience.Tenant, "/multi-session/list-device-sessions", Write: false),
            (handler, client, ct) => handler.ListAsync(client), cancellation);

    public Task<AuthResult<CurrentSession>> SetActiveSessionAsync(DeviceSessionRequest request, CancellationToken cancellation = default) =>
        runner.RunAsync<MultiSession, CurrentSession>(
            new(Audience.Tenant, "/multi-session/set-active", ResourceId: request.SessionId),
            (handler, client, ct) => handler.ActivateAsync(client, request.SessionId), cancellation);

    public Task<AuthResult<Confirmation>> RevokeDeviceSessionAsync(DeviceSessionRequest request, CancellationToken cancellation = default) =>
        runner.RunAsync<MultiSession, Confirmation>(
            new(Audience.Tenant, "/multi-session/revoke", ResourceId: request.SessionId),
            (handler, client, ct) => handler.RevokeAsync(client, request.SessionId), cancellation);
}
