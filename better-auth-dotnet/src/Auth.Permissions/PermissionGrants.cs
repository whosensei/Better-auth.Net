namespace Auth.Permissions;

/// <summary>Effective actions by service and authorized supplier or invitation identifiers.</summary>
public sealed record PermissionGrants(
    IReadOnlyDictionary<string, int[]> Services,
    IReadOnlyCollection<string>? OwnerIds = null);
