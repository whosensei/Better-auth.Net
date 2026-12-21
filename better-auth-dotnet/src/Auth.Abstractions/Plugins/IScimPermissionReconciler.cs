namespace Auth.Abstractions.Plugins;

using System.Data.Common;

/// <summary>One explicitly trusted local SCIM group and application role. Names are case sensitive.</summary>
public sealed record ScimGroupRole(string Directory, Guid GroupId, string Role);

/// <summary>Resolve trusted group mappings for the current tenant.</summary>
public interface IScimGroupPolicy
{
    /// <summary>Map immutable group IDs. The managed domain is null for static directories.</summary>
    IReadOnlyList<string> Roles(string directory, Guid groupId, string? managedDomain);
}

/// <summary>All current SCIM contributions for one account, including an empty set on final removal.</summary>
public sealed record ScimUserRoles(Guid UserId, IReadOnlyList<ScimGroupRole> Sources)
{
    /// <summary>Distinct effective SCIM role names across active assignments.</summary>
    public IReadOnlyList<string> Roles => Sources.Select(s => s.Role).Distinct(StringComparer.Ordinal)
        .Order(StringComparer.Ordinal).ToArray();
}

/// <summary>Optional scoped adapter for application-owned permissions. Preserve non-SCIM grants.</summary>
public interface IScimPermissionReconciler
{
    /// <summary>Replace SCIM contributions for the supplied users inside this transaction.
    /// Return false to reject the mutation. Never commit or dispose the supplied transaction.</summary>
    ValueTask<bool> ReconcileAsync(Guid tenantId, IReadOnlyList<ScimUserRoles> users,
        DbTransaction transaction, CancellationToken cancellation);
}
