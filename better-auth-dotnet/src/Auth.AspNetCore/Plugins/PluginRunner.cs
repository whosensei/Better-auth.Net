using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class PluginHandler<T>(T handler, SessionReader reader, AccountConfirmation confirmation,
    SessionIssuer issuer, AuthDb db, IEnumerable<IPluginGuard> guards) where T : class
{
    internal async ValueTask<bool> AllowedAsync(string route, CancellationToken ct)
    {
        foreach (var guard in guards)
            if (!await guard.AllowAsync(db.Current!.Id, route, ct)) return false;
        return true;
    }

    internal T Handler => handler;
    internal IPluginClient Client(OperationContext operation) =>
        new PluginClient(operation, reader, confirmation, issuer, db);
}

internal sealed class PluginRunner(OperationRunner runner) : IPluginRunner
{
    public Task<AuthResult<T>> RunAsync<THandler, T>(PluginOperation operation,
        Func<THandler, IPluginClient, CancellationToken, Task<AuthResult<T>>> execute,
        CancellationToken cancellation) where THandler : class =>
        runner.RunAsync<PluginHandler<THandler>, T>(new(Audience.Tenant, operation.Route, operation.Write, Recipient: operation.Recipient),
            async (scope, client, ct) =>
            {
                if (!await scope.AllowedAsync(operation.Route, ct)) return new(403, default);
                try { return await execute(scope.Handler, scope.Client(client), ct); }
                catch (DbUpdateException error) when (error.IsUniqueConflict() || error is DbUpdateConcurrencyException)
                {
                    return new(409, default);
                }
            }, cancellation);
}
