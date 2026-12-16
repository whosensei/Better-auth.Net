namespace Auth.Permissions;

/// <summary>Individual grant identifiers used by the application's permission module.</summary>
public enum PermissionAction
{
    /// <summary>Read data.</summary>
    View = 1,
    /// <summary>Create records.</summary>
    Create = 2,
    /// <summary>Modify records.</summary>
    Edit = 3,
    /// <summary>Remove records.</summary>
    Delete = 4
}
