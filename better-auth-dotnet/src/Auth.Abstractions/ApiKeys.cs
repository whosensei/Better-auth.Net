namespace Auth.Abstractions;

/// <summary>Scoped key request. The host authorizes the requested permissions.</summary>
public sealed record ApiKeyCreate(string Name, string[]? Permissions = null, int? ExpiresIn = null, int? Quota = null, string? Metadata = null,
    string ConfigId = "default", Guid? OrganizationId = null);

/// <summary>Owner update. Null fields are unchanged.</summary>
public sealed record ApiKeyUpdate(Guid Id, string? Name = null, bool? Enabled = null, string[]? Permissions = null, string? Metadata = null);

/// <summary>Public key metadata without a recoverable secret.</summary>
public sealed record ApiKeyInfo(Guid Id, Guid? UserId, string Name, string Start, bool Enabled, string[] Permissions,
    DateTimeOffset CreatedAt, DateTimeOffset? ExpiresAt, DateTimeOffset? LastUsedAt, int? Remaining, string? Metadata = null, DateTimeOffset? LastRefillAt = null,
    string ConfigId = "default", Guid? OrganizationId = null);

/// <summary>One-time issuance response.</summary>
public sealed record ApiKeyIssued(string Key, ApiKeyInfo Info)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(ApiKeyIssued);
}

/// <summary>Verified key principal for one request.</summary>
public sealed record ApiKeyPrincipal(Guid TenantId, Guid? UserId, Guid KeyId, string[] Permissions, string ConfigId, Guid? OrganizationId);

/// <summary>Tenant-scoped key lifecycle and server verification.</summary>
public interface IApiKeyService
{
    /// <summary>Issue a key to the session owner.</summary>
    Task<AuthResult<ApiKeyIssued>> CreateAsync(ApiKeyCreate input, CancellationToken cancellation = default);
    /// <summary>List the caller's keys.</summary>
    Task<AuthResult<IReadOnlyList<ApiKeyInfo>>> ListAsync(Guid? organizationId = null, string? configId = null, CancellationToken cancellation = default);
    /// <summary>Read one key by local ID.</summary>
    Task<AuthResult<ApiKeyInfo>> GetAsync(Guid id, CancellationToken cancellation = default);
    /// <summary>Update key settings.</summary>
    Task<AuthResult<ApiKeyInfo>> UpdateAsync(ApiKeyUpdate input, CancellationToken cancellation = default);
    /// <summary>Permanently revoke a key.</summary>
    Task<AuthResult<Confirmation>> DeleteAsync(Guid id, CancellationToken cancellation = default);
    /// <summary>Remove the caller's expired keys.</summary>
    Task<AuthResult<int>> DeleteExpiredAsync(CancellationToken cancellation = default);
    /// <summary>Authorize and charge one use. Never expose this as an anonymous verification oracle.</summary>
    Task<AuthResult<ApiKeyPrincipal>> VerifyAsync(string key, string[] required, CancellationToken cancellation = default);
}
