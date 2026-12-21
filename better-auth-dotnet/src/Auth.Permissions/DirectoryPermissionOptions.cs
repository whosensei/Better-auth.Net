namespace Auth.Permissions;

/// <summary>Explicit role grants by tenant. Empty by default. Each grant keeps its own owner boundary.</summary>
public sealed class DirectoryPermissionOptions
{
    /// <summary>Define the exact role names accepted from the directory role reader.</summary>
    public Dictionary<Guid, Dictionary<string, PermissionGrants>> Tenants { get; set; } = [];
}
