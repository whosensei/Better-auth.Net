using Auth.Core.Users;
using Microsoft.Extensions.Options;

namespace Auth.Permissions.Groups;

internal sealed class GroupPermissionProvider(IOptionsMonitor<GroupPermissionOptions> options) : IPermissionProvider
{
    public ValueTask<IReadOnlyCollection<PermissionGrants>> GetGrantsAsync(
        TenantUser subject, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var grants = new List<PermissionGrants>();
        if (options.CurrentValue.Tenants.TryGetValue(subject.TenantId, out var groups))
        {
            foreach (var group in groups)
            {
                if (group.Members.TryGetValue(subject.UserId, out var owners))
                    grants.Add(new PermissionGrants(group.Services, owners));
            }
        }
        return ValueTask.FromResult<IReadOnlyCollection<PermissionGrants>>(grants);
    }
}
