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
    string? Timezone = null, Guid? Manager = null);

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
    /// <summary>Explicitly adopt a matching local account. Unsupported stores reject adoption.</summary>
    Task<AuthResult<DirectoryEntry>> AdoptAsync(string directory, DirectoryEntry entry, CancellationToken ct) =>
        Task.FromResult(new AuthResult<DirectoryEntry>(403, null));
    /// <summary>Create, modify or delete with atomic membership and credential changes.</summary>
    Task<AuthResult<DirectoryEntry>> SaveAsync(string directory, DirectoryEntry entry, bool delete, CancellationToken ct);
}
