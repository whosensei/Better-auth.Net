namespace Auth.Permissions;

/// <summary>Ownership resolved by the host from the target record or parent collection.</summary>
public sealed record ResourceScope(Guid TenantId, string? ExternalType = null, string? OwnerId = null);
