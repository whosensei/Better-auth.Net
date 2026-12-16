using Auth.Core.Users;
using Auth.Permissions;

// The demo assigns every org user the Studio member group.
internal sealed class StudioPermissionProvider : IPermissionProvider
{
    private static readonly PermissionGrants Member = new(new Dictionary<string, int[]>
    {
        ["Projects"] = [1, 2, 3],
        ["Reports"] = [1]
    });

    public ValueTask<IReadOnlyCollection<PermissionGrants>> GetGrantsAsync(TenantUser subject,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult<IReadOnlyCollection<PermissionGrants>>(
            subject.Classification.IsExternal ? [] : [Member]);
    }
}
