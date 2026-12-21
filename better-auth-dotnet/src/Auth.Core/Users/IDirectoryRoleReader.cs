namespace Auth.Core.Users;

/// <summary>Reads current directory roles only for a subject in the already bound tenant.</summary>
public interface IDirectoryRoleReader
{
    /// <summary>Return distinct role names contributed by active, trusted assignments.</summary>
    Task<IReadOnlyCollection<string>> ReadAsync(TenantUser subject, CancellationToken cancellation);
}
