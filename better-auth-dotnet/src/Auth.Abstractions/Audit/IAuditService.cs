namespace Auth.Abstractions;

/// <summary>Read authentication history using a live platform administrator session.</summary>
public interface IAuditService
{
    /// <summary>Search all workspaces or one exact workspace, including suspended tenants.</summary>
    Task<AuthResult<AuditPage>> SearchAsync(AuditQuery query, CancellationToken cancellation = default);
}
