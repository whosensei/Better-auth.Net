namespace Auth.Abstractions;

/// <summary>Exact SCIM permissions. Write does not imply read.</summary>
public static class ScimScopes
{
    /// <summary>Read Users and service discovery.</summary>
    public const string UsersRead = "scim.users.read";
    /// <summary>Create, change and remove Users.</summary>
    public const string UsersWrite = "scim.users.write";
    /// <summary>Read Groups.</summary>
    public const string GroupsRead = "scim.groups.read";
    /// <summary>Create, change and remove Groups.</summary>
    public const string GroupsWrite = "scim.groups.write";
}

/// <summary>Unique creation request and immutable provisioning domain.</summary>
public sealed record ScimConnectionCreate(Guid RequestId, string Name, string Domain, ScimGrant Grant);

/// <summary>Explicit permissions and an absolute expiration deadline.</summary>
public sealed record ScimGrant(string[] Scopes, DateTimeOffset Expires);

/// <summary>Issue a new credential. Optionally revoke one current credential in the same transaction.</summary>
public sealed record ScimRotation(ScimGrant Grant, Guid? Replace = null);

/// <summary>Editable display label. Directory identity and domain stay fixed.</summary>
public sealed record ScimConnectionUpdate(string Name);

/// <summary>Managed connection summary. A disabled directory can never be reactivated.</summary>
public sealed record ScimConnection(string Id, string Name, string Domain, DateTimeOffset Created,
    DateTimeOffset? Disabled, DateTimeOffset? Completed);

/// <summary>Credential metadata, excluding secret and digest.</summary>
public sealed record ScimCredential(Guid Id, string[] Scopes, DateTimeOffset Created, DateTimeOffset Expires,
    DateTimeOffset? Revoked, DateTimeOffset? LastUsed);

/// <summary>Connection details and credential history.</summary>
public sealed record ScimConnectionDetail(ScimConnection Connection, ScimCredential[] Credentials);

/// <summary>One-time bearer disclosure on successful creation or rotation.</summary>
public sealed record ScimIssued(ScimConnection Connection, ScimCredential Credential, string Token)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(ScimIssued);
}

/// <summary>Ordered administrative changes without credential material.</summary>
public sealed record ScimConnectionEvent(long Sequence, string Action, Guid Actor, Guid? Credential, DateTimeOffset Created);

/// <summary>Committed user count and exclusive cursor for a bounded permission replay.</summary>
public sealed record ScimReconciliation(int Count, Guid? Next);

/// <summary>Tenant-bound management. Requires a verified, authorized administrator session.</summary>
public interface IScimConnections
{
    /// <summary>Replay up to 100 tenant users through the host permission reconciler. Server-side only.</summary>
    Task<AuthResult<ScimReconciliation>> ReconcilePermissionsAsync(Guid? after = null, CancellationToken cancellation = default);
    /// <summary>Create a connection and initial credential atomically.</summary>
    Task<AuthResult<ScimIssued>> CreateAsync(ScimConnectionCreate request, CancellationToken cancellation = default);
    /// <summary>List active and retired connections.</summary>
    Task<AuthResult<ScimConnection[]>> ListAsync(CancellationToken cancellation = default);
    /// <summary>Read a connection with redacted credential metadata.</summary>
    Task<AuthResult<ScimConnectionDetail>> GetAsync(string id, CancellationToken cancellation = default);
    /// <summary>Rename an active connection.</summary>
    Task<AuthResult<ScimConnection>> UpdateAsync(string id, ScimConnectionUpdate request, CancellationToken cancellation = default);
    /// <summary>Issue a replacement or overlapping credential.</summary>
    Task<AuthResult<ScimIssued>> RotateAsync(string id, ScimRotation request, CancellationToken cancellation = default);
    /// <summary>Revoke a single credential immediately.</summary>
    Task<AuthResult<Confirmation>> RevokeAsync(string id, Guid credential, CancellationToken cancellation = default);
    /// <summary>Disable all credentials and reconcile directory assignments. Retry to resume cleanup.</summary>
    Task<AuthResult<ScimConnection>> DecommissionAsync(string id, CancellationToken cancellation = default);
    /// <summary>Read the next 100 lifecycle events after a sequence number.</summary>
    Task<AuthResult<ScimConnectionEvent[]>> EventsAsync(string id, long after = 0, CancellationToken cancellation = default);
}
