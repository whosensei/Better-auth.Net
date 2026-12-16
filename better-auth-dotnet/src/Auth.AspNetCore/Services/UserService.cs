namespace Auth.AspNetCore;

internal sealed class UserService(OperationRunner runner) : IUserService
{
    public Task<AuthResult<UserPage>> ListUsersAsync(string slug, UserQuery input, CancellationToken cancellation = default) =>
        runner.RunAsync<UserDirectoryHandler, UserPage>(
            new(Audience.Workspace, "/tenants/{slug}/users", Slug: slug, Write: false),
            (handler, client, ct) => handler.ListAsync(input, ct), cancellation);

    public Task<AuthResult<UserSummary>> GetUserAsync(string slug, Guid userId, CancellationToken cancellation = default) =>
        runner.RunAsync<UserDirectoryHandler, UserSummary>(
            new(Audience.Workspace, "/tenants/{slug}/users/{userId:guid}", Slug: slug, UserId: userId, Write: false),
            (handler, client, ct) => handler.GetAsync(userId, ct), cancellation);

    public Task<AuthResult<UserResponse>> CreateUserAsync(string slug, CreateTenantUserRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<CreateTenantUserHandler, UserResponse>(
            new(Audience.Workspace, "/tenants/{slug}/users", Slug: slug),
            (handler, client, ct) => handler.HandleAsync(input, client), cancellation);

    public Task<AuthResult<Confirmation>> UpdateUserAsync(string slug, Guid userId, AdminUserUpdate input, CancellationToken cancellation = default) =>
        runner.RunAsync<AdminUserHandler, Confirmation>(
            new(Audience.Workspace, "/tenants/{slug}/users/{userId:guid}/update", Slug: slug, UserId: userId),
            (handler, client, ct) => handler.UpdateAsync(userId, input, ct), cancellation);

    public Task<AuthResult<Confirmation>> SetPasswordAsync(string slug, Guid userId, SetUserPasswordRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<AdminUserHandler, Confirmation>(
            new(Audience.Workspace, "/tenants/{slug}/users/{userId:guid}/set-password", Slug: slug, UserId: userId),
            (handler, client, ct) => handler.PasswordAsync(userId, input, ct), cancellation);

    public Task<AuthResult<UserStatus>> SuspendUserAsync(string slug, Guid userId, SuspensionRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<ManageUsersHandler, UserStatus>(
            new(Audience.Workspace, "/tenants/{slug}/users/{userId:guid}/suspend", Slug: slug, UserId: userId),
            (handler, client, ct) => handler.SuspendAsync(userId, input, ct), cancellation);

    public Task<AuthResult<UserStatus>> ReactivateUserAsync(string slug, Guid userId, CancellationToken cancellation = default) =>
        runner.RunAsync<ManageUsersHandler, UserStatus>(
            new(Audience.Workspace, "/tenants/{slug}/users/{userId:guid}/reactivate", Slug: slug, UserId: userId),
            (handler, client, ct) => handler.ReactivateAsync(userId, ct), cancellation);

    public Task<AuthResult<IReadOnlyList<SessionResponse>>> ListSessionsAsync(string slug, Guid userId, CancellationToken cancellation = default) =>
        runner.RunAsync<AdminSessionsHandler, IReadOnlyList<SessionResponse>>(
            new(Audience.Workspace, "/tenants/{slug}/users/{userId:guid}/sessions", Slug: slug, UserId: userId, Write: false),
            (handler, client, ct) => handler.ListAsync(userId, ct), cancellation);

    public Task<AuthResult<Confirmation>> RevokeSessionAsync(string slug, Guid userId, Guid sessionId, CancellationToken cancellation = default) =>
        runner.RunAsync<AdminSessionsHandler, Confirmation>(
            new(Audience.Workspace, "/tenants/{slug}/users/{userId:guid}/sessions/{sessionId:guid}/revoke", Slug: slug, UserId: userId, ResourceId: sessionId),
            (handler, client, ct) => handler.RevokeAsync(userId, sessionId, ct), cancellation);

    public Task<AuthResult<UserStatus>> RevokeSessionsAsync(string slug, Guid userId, CancellationToken cancellation = default) =>
        runner.RunAsync<ManageUsersHandler, UserStatus>(
            new(Audience.Workspace, "/tenants/{slug}/users/{userId:guid}/revoke-sessions", Slug: slug, UserId: userId),
            (handler, client, ct) => handler.RevokeAsync(userId, ct), cancellation);

    public Task<AuthResult<Confirmation>> DeleteUserAsync(string slug, Guid userId, CancellationToken cancellation = default) =>
        runner.RunAsync<AdminUserHandler, Confirmation>(
            new(Audience.Workspace, "/tenants/{slug}/users/{userId:guid}/delete", Slug: slug, UserId: userId),
            (handler, client, ct) => handler.DeleteAsync(userId, ct), cancellation);

    public Task<AuthResult<CurrentSession>> ImpersonateAsync(string slug, Guid userId, CancellationToken cancellation = default) =>
        runner.RunAsync<ImpersonationHandler, CurrentSession>(
            new(Audience.Workspace, "/tenants/{slug}/users/{userId:guid}/impersonate", Slug: slug, UserId: userId),
            (handler, client, ct) => handler.StartAsync(userId, client), cancellation);

    public Task<AuthResult<CurrentSession>> GetImpersonationAsync(string slug, CancellationToken cancellation = default) =>
        runner.RunAsync<ImpersonationHandler, CurrentSession>(
            new(Audience.Workspace, "/tenants/{slug}/users/impersonation", Slug: slug, Write: false),
            (handler, client, ct) => handler.CurrentAsync(client), cancellation);

    public Task<AuthResult<Confirmation>> StopImpersonationAsync(string slug, CancellationToken cancellation = default) =>
        runner.RunAsync<ImpersonationHandler, Confirmation>(
            new(Audience.Workspace, "/tenants/{slug}/users/impersonation/stop", Slug: slug),
            (handler, client, ct) => handler.StopAsync(client), cancellation);
}
