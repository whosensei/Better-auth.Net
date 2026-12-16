namespace Auth.Permissions.Groups;

/// <summary>Reloadable standalone group definitions keyed by tenant ID.</summary>
public sealed class GroupPermissionOptions
{
    /// <summary>Groups within each tenant. Memberships are indexed by user ID.</summary>
    public Dictionary<Guid, List<PermissionGroup>> Tenants { get; set; } = [];
}
