using System.Data.Common;

namespace Auth.Abstractions.Plugins;

/// <summary>Register one scoped implementation. Each operation receives a new scope.</summary>
public interface IUserProvisioningHooks
{
    /// <summary>Resolve verified enterprise sign-ins and validated SCIM User POST requests.</summary>
    ValueTask<IdentityResolution> ResolveAsync(ProvisioningRequest request, CancellationToken cancellation) =>
        ValueTask.FromResult(IdentityResolution.Default);

    /// <summary>Fetch and validate host data before insertion. Return a display name or null to reject.</summary>
    ValueTask<string?> BeforeCreateAsync(ProvisioningRequest request, CancellationToken cancellation) =>
        ValueTask.FromResult<string?>(request.Name);

    /// <summary>Write host data using this transaction after creation or enterprise linking, including opted-in repeat sign-ins.
    /// Return false to roll back. The library owns the transaction and connection.</summary>
    ValueTask<bool> BeforeCommitAsync(ProvisioningRequest request, Guid userId, bool created,
        DbTransaction transaction, CancellationToken cancellation) => ValueTask.FromResult(true);

    /// <summary>Reconcile each SCIM User mutation inside its SQL transaction. Return false to roll back.</summary>
    ValueTask<bool> ReconcileDirectoryAsync(DirectoryChange change, DbTransaction transaction,
        CancellationToken cancellation) => ValueTask.FromResult(true);
}
