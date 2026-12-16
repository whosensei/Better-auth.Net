using Auth.Core.Users;
namespace Auth.Permissions;

/// <summary>Combines current group grants with tenant and external resource boundaries.</summary>
public sealed class PermissionEvaluator(IPermissionProvider provider)
{
    /// <summary>Unscoped checks permit only org users. External users need matching resource ownership.</summary>
    public async ValueTask<bool> AllowsAsync(TenantUser subject, string service, PermissionAction action,
        ResourceScope? resource = null, CancellationToken cancellationToken = default)
    {
        if (subject.TenantId == Guid.Empty || subject.UserId == Guid.Empty || string.IsNullOrWhiteSpace(service)
            || !Enum.IsDefined(action) || (resource != null && resource.TenantId != subject.TenantId))
            return false;

        var groups = await provider.GetGrantsAsync(subject, cancellationToken);
        foreach (var group in groups)
        {
            if (!group.Services.TryGetValue(service, out var actions) || !actions.Contains((int)action))
                continue;

            // Evaluate ownership and actions within the same group to avoid combining unrelated grants.
            if (!subject.Classification.IsExternal)
                return true;

            if (resource != null && resource.ExternalType == subject.Classification.ExternalType
                && !string.IsNullOrWhiteSpace(resource.OwnerId)
                && group.OwnerIds?.Contains(resource.OwnerId, StringComparer.Ordinal) == true)
                return true;
        }
        return false;
    }
}
