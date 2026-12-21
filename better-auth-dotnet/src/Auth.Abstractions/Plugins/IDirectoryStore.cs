namespace Auth.Abstractions.Plugins;

/// <summary>Directory projection. User names are canonical email addresses.</summary>
public sealed record DirectoryEntry(Guid Id, string? UserName, string DisplayName, string? ExternalId, bool Active,
    Guid[] Members, DateTimeOffset Created, DateTimeOffset Modified, string? Version = null, DirectoryProfile? Profile = null);

/// <summary>SCIM core name and enterprise extension.</summary>
public sealed record DirectoryProfile(
    string? EmployeeNumber = null,
    string? CostCenter = null,
    string? Organization = null,
    string? Division = null,
    string? Department = null,
    string? GivenName = null,
    string? FamilyName = null,
    string? Title = null,
    string? UserType = null,
    string? Locale = null,
    string? PreferredLanguage = null,
    string? Timezone = null, Guid? Manager = null, DirectoryAttributes? Attributes = null);

/// <summary>Additional profile data scoped to one directory. Roles and entitlements confer no grants.</summary>
public sealed record DirectoryAttributes(string? Formatted = null, string? MiddleName = null,
    string? HonorificPrefix = null, string? HonorificSuffix = null, DirectoryValue[]? Emails = null,
    DirectoryValue[]? PhoneNumbers = null, DirectoryValue[]? Addresses = null, DirectoryValue[]? Roles = null,
    DirectoryValue[]? Entitlements = null);

/// <summary>Typed directory contact, address, role or entitlement. Address entries use structured fields.</summary>
public sealed record DirectoryValue(string? Value = null, string? Type = null, bool? Primary = null,
    string? Display = null, string? Formatted = null, string? StreetAddress = null, string? Locality = null,
    string? Region = null, string? PostalCode = null, string? Country = null);

/// <summary>Validated equality criterion.</summary>
public sealed record DirectoryCriterion(string Field, string Value);
/// <summary>Validated equality filter and zero-based page.</summary>
public sealed record DirectoryQuery(bool Groups, DirectoryCriterion[] Criteria, int Skip, int Take);
/// <summary>Directory-bound storage with optimistic version checks.</summary>
public interface IDirectoryStore
{
    /// <summary>Read one record.</summary>
    Task<DirectoryEntry?> FindAsync(string directory, bool groups, Guid id, CancellationToken ct);
    /// <summary>Return filtered total and page.</summary>
    Task<(int Total, DirectoryEntry[] Rows)> ListAsync(string directory, DirectoryQuery query, CancellationToken ct);
    /// <summary>Resolve a stable source including inactive and retained mappings.</summary>
    Task<DirectoryEntry?> FindSourceAsync(string directory, string externalId, CancellationToken ct);
    /// <summary>Persist a validated change with ownership, access and host reconciliation in one transaction.</summary>
    Task<AuthResult<DirectoryEntry>> SaveAsync(string directory, DirectoryEntry entry, DirectoryWrite write, CancellationToken ct);
}

/// <summary>Server-selected write policy. Profile authority is fixed on first link.</summary>
public sealed record DirectoryWrite(bool Delete = false, bool Adopt = false, bool Reprovision = false,
    bool ManageLinkedProfile = false, bool PurgeCreatedAccount = false, Guid? ManagedCredential = null);

/// <summary>SCIM User state before and after a transaction. Null Current means DELETE.
/// ActiveDirectories contains the remaining active sources in this tenant.</summary>
public sealed record DirectoryChange(Guid TenantId, string Directory, Guid UserId, DirectoryEntry? Previous,
    DirectoryEntry? Current, bool ManagesProfile, bool Reprovisioned, bool AccountRemoved, IReadOnlyList<string> ActiveDirectories);
