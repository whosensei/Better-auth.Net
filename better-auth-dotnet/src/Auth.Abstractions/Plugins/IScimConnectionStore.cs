namespace Auth.Abstractions.Plugins;

/// <summary>Validated managed principal for one operation.</summary>
public sealed record ScimPrincipal(string Directory, string Domain, Guid Credential, string[] Scopes);

/// <summary>Tenant-scoped catalog. Only fingerprints cross the persistence boundary.</summary>
public interface IScimConnectionStore
{
    /// <summary>Replay the next tenant batch into the host permission store atomically.</summary>
    Task<AuthResult<ScimReconciliation>> ReconcilePermissionsAsync(Guid? after, CancellationToken ct);
    /// <summary>Find an enabled, unexpired and non-revoked credential.</summary>
    Task<ScimPrincipal?> AuthenticateAsync(string digest, DateTimeOffset now, CancellationToken ct);
    /// <summary>Insert a directory and initial grant with a unique request ID.</summary>
    Task<AuthResult<ScimConnection>> CreateAsync(ScimConnection connection, Guid requestId, ScimCredential credential,
        string digest, Guid actor, CancellationToken ct);
    /// <summary>Return all tenant connections.</summary>
    Task<ScimConnection[]> ListAsync(CancellationToken ct);
    /// <summary>Read the immutable domain for issuance policy without loading credential history.</summary>
    Task<string?> DomainAsync(string id, CancellationToken ct);
    /// <summary>Read credential metadata.</summary>
    Task<ScimConnectionDetail?> GetAsync(string id, CancellationToken ct);
    /// <summary>Update an active directory label.</summary>
    Task<AuthResult<ScimConnection>> RenameAsync(string id, string name, Guid actor, DateTimeOffset now, CancellationToken ct);
    /// <summary>Serialize issuance and enforce the active credential ceiling.</summary>
    Task<AuthResult<ScimConnection>> RotateAsync(string id, ScimCredential credential, string digest, Guid? replace,
        int limit, Guid actor, CancellationToken ct);
    /// <summary>Invalidate one credential.</summary>
    Task<AuthResult<Confirmation>> RevokeAsync(string id, Guid credential, Guid actor, DateTimeOffset now, CancellationToken ct);
    /// <summary>Disable first, then reconcile this source without deleting accounts.</summary>
    Task<AuthResult<ScimConnection>> DecommissionAsync(string id, Guid actor, DateTimeOffset now, CancellationToken ct);
    /// <summary>Read the next page of administrative events.</summary>
    Task<ScimConnectionEvent[]?> EventsAsync(string id, long after, CancellationToken ct);
}
