namespace Auth.Abstractions;

/// <summary>Platform administrator operations scoped to one workspace.</summary>
public interface IUserService
{
    /// <summary>Search and page the tenant directory.</summary>
    Task<AuthResult<UserPage>> ListUsersAsync(string slug, UserQuery input, CancellationToken cancellation = default);

    /// <summary>Get one tenant user.</summary>
    Task<AuthResult<UserSummary>> GetUserAsync(string slug, Guid userId, CancellationToken cancellation = default);

    /// <summary>Provision a user.</summary>
    Task<AuthResult<UserResponse>> CreateUserAsync(string slug, CreateTenantUserRequest input, CancellationToken cancellation = default);

    /// <summary>Edit a tenant user.</summary>
    Task<AuthResult<Confirmation>> UpdateUserAsync(string slug, Guid userId, AdminUserUpdate input, CancellationToken cancellation = default);

    /// <summary>Replace the password and revoke sessions.</summary>
    Task<AuthResult<Confirmation>> SetPasswordAsync(string slug, Guid userId, SetUserPasswordRequest input, CancellationToken cancellation = default);

    /// <summary>Suspend indefinitely or for a specified duration.</summary>
    Task<AuthResult<UserStatus>> SuspendUserAsync(string slug, Guid userId, SuspensionRequest input, CancellationToken cancellation = default);

    /// <summary>End suspension.</summary>
    Task<AuthResult<UserStatus>> ReactivateUserAsync(string slug, Guid userId, CancellationToken cancellation = default);

    /// <summary>List active sessions without credentials.</summary>
    Task<AuthResult<IReadOnlyList<SessionResponse>>> ListSessionsAsync(string slug, Guid userId, CancellationToken cancellation = default);

    /// <summary>Revoke a specific session.</summary>
    Task<AuthResult<Confirmation>> RevokeSessionAsync(string slug, Guid userId, Guid sessionId, CancellationToken cancellation = default);

    /// <summary>Revoke all sessions.</summary>
    Task<AuthResult<UserStatus>> RevokeSessionsAsync(string slug, Guid userId, CancellationToken cancellation = default);

    /// <summary>Permanently remove a tenant user.</summary>
    Task<AuthResult<Confirmation>> DeleteUserAsync(string slug, Guid userId, CancellationToken cancellation = default);

    /// <summary>Start an impersonation bound to this platform login.</summary>
    Task<AuthResult<CurrentSession>> ImpersonateAsync(string slug, Guid userId, CancellationToken cancellation = default);

    /// <summary>Read the current delegated identity.</summary>
    Task<AuthResult<CurrentSession>> GetImpersonationAsync(string slug, CancellationToken cancellation = default);

    /// <summary>End this platform login’s delegated session.</summary>
    Task<AuthResult<Confirmation>> StopImpersonationAsync(string slug, CancellationToken cancellation = default);
}
