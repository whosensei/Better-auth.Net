namespace Auth.AspNetCore;

internal sealed class SessionService(OperationRunner runner) : ISessionService
{
    public Task<AuthResult<CurrentSession>> GetSessionAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<GetSessionHandler, CurrentSession>(
            new(Audience.Tenant, "/get-session", Write: false),
            (handler, client, ct) => handler.HandleAsync(client), cancellation);

    public Task<AuthResult<IReadOnlyList<SessionResponse>>> ListSessionsAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<ListSessionsHandler, IReadOnlyList<SessionResponse>>(
            new(Audience.Tenant, "/list-sessions", Write: false),
            (handler, client, ct) => handler.HandleAsync(client), cancellation);

    public Task<AuthResult<SessionRenewal>> RefreshSessionAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<RefreshSessionHandler, SessionRenewal>(
            new(Audience.Tenant, "/refresh-session"),
            (handler, client, ct) => handler.HandleAsync(client), cancellation);

    public Task<AuthResult<Confirmation>> RevokeSessionAsync(RevokeSessionRequest request, CancellationToken cancellation = default) =>
        runner.RunAsync<RevokeSessionsHandler, Confirmation>(
            new(Audience.Tenant, "/revoke-session", ResourceId: request.SessionId),
            (handler, client, ct) => handler.OneAsync(request, client), cancellation);

    public Task<AuthResult<Confirmation>> RevokeOtherSessionsAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<RevokeSessionsHandler, Confirmation>(
            new(Audience.Tenant, "/revoke-other-sessions"),
            (handler, client, ct) => handler.OthersAsync(client), cancellation);

    public Task<AuthResult<Confirmation>> RevokeAllSessionsAsync(CancellationToken cancellation = default) =>
        runner.RunAsync<RevokeSessionsHandler, Confirmation>(
            new(Audience.Tenant, "/revoke-sessions"),
            (handler, client, ct) => handler.AllAsync(client), cancellation);
}
