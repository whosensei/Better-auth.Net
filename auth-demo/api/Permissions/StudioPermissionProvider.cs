using System.Text.Json;
using Auth.Core.Credentials;
using Auth.Core.Users;
using Auth.Permissions;

// The demo assigns every org user the Studio member group.
internal sealed class StudioPermissionProvider : IVersionedPermissionProvider
{
    private static readonly PermissionGrants Member = new(new Dictionary<string, int[]>
    {
        ["Projects"] = [1, 2, 3],
        ["Reports"] = [1]
    });

    // The demo's only grant input is immutable configuration plus the subject classification.
    private static readonly string Revision = OpaqueToken.Hash(JsonSerializer.Serialize(Member));

    public ValueTask<string> GetGrantVersionAsync(TenantUser subject, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(Revision);
    }

    public ValueTask<IReadOnlyCollection<PermissionGrants>> GetGrantsAsync(TenantUser subject,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult<IReadOnlyCollection<PermissionGrants>>(
            subject.Classification.IsExternal ? [] : [Member]);
    }
}
