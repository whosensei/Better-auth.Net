namespace Auth.Abstractions.Plugins;

/// <summary>Disposal without a commit rolls back all changes in the operation scope.</summary>
public interface IPluginTransaction : IAsyncDisposable
{
    /// <summary>Commit the operation's staged database writes.</summary>
    Task CommitAsync(CancellationToken cancellation);
}

/// <summary>Transactions shared by the store, account and session adapters.</summary>
public interface IPluginTransactions
{
    /// <summary>Begin an atomic operation, optionally retaining read locks until commit.</summary>
    Task<IPluginTransaction> BeginAsync(CancellationToken cancellation, bool repeatableRead = false);
}
