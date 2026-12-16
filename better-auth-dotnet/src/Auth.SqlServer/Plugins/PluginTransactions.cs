using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed class PluginTransactions(AuthDb db) : IPluginTransactions
{
    public async Task<IPluginTransaction> BeginAsync(CancellationToken cancellation, bool repeatableRead = false) =>
        new Transaction(await db.Database.BeginTransactionAsync(repeatableRead
            ? System.Data.IsolationLevel.RepeatableRead : System.Data.IsolationLevel.ReadCommitted, cancellation));

    private sealed class Transaction(Microsoft.EntityFrameworkCore.Storage.IDbContextTransaction inner) : IPluginTransaction
    {
        public Task CommitAsync(CancellationToken cancellation) => inner.CommitAsync(cancellation);
        public ValueTask DisposeAsync() => inner.DisposeAsync();
    }
}
