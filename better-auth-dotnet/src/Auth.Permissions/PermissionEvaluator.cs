using Auth.Core.Users;
using Microsoft.Extensions.Options;

namespace Auth.Permissions;

/// <summary>Combines current group grants with tenant and external resource boundaries.</summary>
public sealed class PermissionEvaluator(IPermissionProvider provider, IDirectoryRoleReader? directory = null,
    IOptionsSnapshot<DirectoryPermissionOptions>? options = null)
{
    /// <summary>Unscoped checks permit only org users. External users need matching resource ownership.</summary>
    public async ValueTask<bool> AllowsAsync(TenantUser subject, string service, PermissionAction action,
        ResourceScope? resource = null, CancellationToken cancellationToken = default)
    {
        if (subject.TenantId == Guid.Empty || subject.UserId == Guid.Empty || string.IsNullOrWhiteSpace(service)
            || !Enum.IsDefined(action) || (resource != null && resource.TenantId != subject.TenantId))
            return false;

        var groups = await provider.GetGrantsAsync(subject, cancellationToken);
        if (groups.Any(Allows)) return true;
        if (directory == null || options == null ||
            !options.Value.Tenants.TryGetValue(subject.TenantId, out var definitions) || definitions.Count == 0)
            return false;
        var roles = await directory.ReadAsync(subject, cancellationToken);
        return definitions.Any(pair => roles.Contains(pair.Key, StringComparer.Ordinal) && Allows(pair.Value));

        bool Allows(PermissionGrants group)
        {
            if (!group.Services.TryGetValue(service, out var actions) || !actions.Contains((int)action))
                return false;

            // Evaluate ownership and actions within the same group to avoid combining unrelated grants.
            if (!subject.Classification.IsExternal)
                return true;

            return resource != null && resource.ExternalType == subject.Classification.ExternalType
                && !string.IsNullOrWhiteSpace(resource.OwnerId)
                && group.OwnerIds?.Contains(resource.OwnerId, StringComparer.Ordinal) == true;
        }
    }
}
