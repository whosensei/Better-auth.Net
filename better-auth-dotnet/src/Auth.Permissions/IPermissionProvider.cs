using Auth.Core.Users;
namespace Auth.Permissions;

/// <summary>Adapter to the host's authoritative group and membership data.</summary>
public interface IPermissionProvider
{
    /// <summary>Returns current grants or an empty collection if the subject has no access.</summary>
    ValueTask<IReadOnlyCollection<PermissionGrants>> GetGrantsAsync(TenantUser subject, CancellationToken cancellationToken);
}

/// <summary>Opt in to cached grants by providing an authoritative revision for each subject.</summary>
public interface IVersionedPermissionProvider : IPermissionProvider
{
    /// <summary>Read a nonempty revision from the source of truth on every check. Change it atomically
    /// with any change to membership, group actions, ownership or other grant inputs. Never reuse a
    /// revision for different grants. Throw if the current revision cannot be established.</summary>
    ValueTask<string> GetGrantVersionAsync(TenantUser subject, CancellationToken cancellationToken);
}
