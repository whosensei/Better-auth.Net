using Auth.Core.Users;
namespace Auth.Permissions;

/// <summary>Adapter to the host's authoritative group and membership data.</summary>
public interface IPermissionProvider
{
    /// <summary>Returns current grants or an empty collection if the subject has no access.</summary>
    ValueTask<IReadOnlyCollection<PermissionGrants>> GetGrantsAsync(TenantUser subject, CancellationToken cancellationToken);
}
