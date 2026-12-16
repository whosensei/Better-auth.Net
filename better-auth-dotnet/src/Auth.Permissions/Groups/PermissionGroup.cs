namespace Auth.Permissions.Groups;

/// <summary>Standalone group with service grants and member-specific external owner IDs.</summary>
public sealed class PermissionGroup
{
    /// <summary>Members and their authorized external resource owners. Org users use an empty array.</summary>
    public Dictionary<Guid, string[]> Members { get; set; } = [];

    /// <summary>Numeric actions granted by this group for each service.</summary>
    public Dictionary<string, int[]> Services { get; set; } = [];
}
