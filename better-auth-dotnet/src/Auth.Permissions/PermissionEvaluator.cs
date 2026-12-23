using Auth.Core.Caching;
using Auth.Core.Credentials;
using Auth.Core.Users;
using Microsoft.Extensions.Options;

namespace Auth.Permissions;

/// <summary>Combines current group grants with tenant and external resource boundaries.</summary>
public sealed class PermissionEvaluator(IPermissionProvider provider, IDirectoryRoleReader? directory = null,
    IOptionsSnapshot<DirectoryPermissionOptions>? options = null, IAuthReadCache? cache = null)
{
    /// <summary>Unscoped checks permit only org users. External users need matching resource ownership.</summary>
    public async ValueTask<bool> AllowsAsync(TenantUser subject, string service, PermissionAction action,
        ResourceScope? resource = null, CancellationToken cancellationToken = default)
    {
        if (subject.TenantId == Guid.Empty || subject.UserId == Guid.Empty || string.IsNullOrWhiteSpace(service)
            || !Enum.IsDefined(action) || (resource != null && resource.TenantId != subject.TenantId))
            return false;

        var groups = await GrantsAsync(subject, cancellationToken);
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

    private async ValueTask<IReadOnlyCollection<PermissionGrants>> GrantsAsync(TenantUser subject, CancellationToken ct)
    {
        if (cache?.CachePermissions != true || provider is not IVersionedPermissionProvider versioned)
            return await provider.GetGrantsAsync(subject, ct);

        var revision = await versioned.GetGrantVersionAsync(subject, ct);
        if (string.IsNullOrWhiteSpace(revision))
            throw new InvalidOperationException("The grant revision is unavailable.");
        var providerId = OpaqueToken.Hash(provider.GetType().AssemblyQualifiedName!);
        var category = OpaqueToken.Hash(subject.Classification.ExternalType ?? "");
        var key = $"permissions:{providerId}:{subject.UserId:N}:{category}:{OpaqueToken.Hash(revision)}";
        var hit = await cache.ReadAsync<PermissionGrants[]>(subject.TenantId, key, ct);
        if (hit != null) return hit;

        var grants = (await provider.GetGrantsAsync(subject, ct)).ToArray();
        // A change during the fill must never publish a mismatched snapshot.
        if (await versioned.GetGrantVersionAsync(subject, ct) != revision)
            return await provider.GetGrantsAsync(subject, ct);
        await cache.WriteAsync(subject.TenantId, key, grants, TimeSpan.FromMinutes(5), ct);
        return grants;
    }
}
