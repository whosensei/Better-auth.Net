using Auth.SqlServer;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.AspNetCore;

internal enum Audience { Tenant, Platform, Administrator, Workspace, InactiveWorkspace }

internal sealed record AuthOperation(Audience Audience, string Route, bool Write = true, string? Slug = null,
    string? Recipient = null, Guid? UserId = null, Guid? ResourceId = null);

internal sealed class OperationRunner(IServiceScopeFactory scopes, AuthContext caller)
{
    internal async Task<AuthResult<T>> RunAsync<THandler, T>(AuthOperation operation,
        Func<THandler, OperationContext, CancellationToken, Task<AuthResult<T>>> execute, CancellationToken cancellation)
        where THandler : class
    {
        cancellation.ThrowIfCancellationRequested();
        // Each call gets fresh tenant binding, policy, session verification and EF tracking.
        await using var scope = scopes.CreateAsyncScope();
        return await ExecuteAsync(scope.ServiceProvider, caller.Open(), operation, execute, cancellation);
    }

    internal static Task<AuthResult<CurrentSession>> ReadSnapshotAsync(IServiceProvider services,
        OperationContext client) =>
        ExecuteAsync<GetSessionHandler, CurrentSession>(services, client,
            new(Audience.Tenant, "/get-session", Write: false),
            (handler, context, _) => handler.HandleAsync(context), client.Cancellation);

    private static async Task<AuthResult<T>> ExecuteAsync<THandler, T>(IServiceProvider services,
        OperationContext client, AuthOperation operation,
        Func<THandler, OperationContext, CancellationToken, Task<AuthResult<T>>> execute, CancellationToken cancellation)
        where THandler : class
    {
        var aborted = client.Cancellation;
        using var linked = aborted.CanBeCanceled && cancellation.CanBeCanceled && aborted != cancellation
            ? CancellationTokenSource.CreateLinkedTokenSource(cancellation, aborted) : null;
        var ct = linked?.Token ?? (aborted.CanBeCanceled ? aborted : cancellation);
        ct.ThrowIfCancellationRequested();
        client.Cancellation = ct;
        var db = services.GetRequiredService<AuthDb>();
        var rejection = await services.GetRequiredService<OperationAuthorizer>().AuthorizeAsync(operation, client, ct);
        // Keep unbound native platform checks usable without opening a database connection.
        if (rejection != null && !client.IsWeb && client.Administrator == null && db.Current == null)
        {
            services.GetRequiredService<AuditWriter>().RecordRejected(operation, rejection.Status);
            return rejection.As<T>();
        }
        client.Audit = services.GetRequiredService<AuditSubject>();
        if (client.ValidatedSession is { } authenticated)
        {
            client.Audit.UserId = authenticated.UserId;
            client.Audit.ResourceId = authenticated.Id;
        }
        var audit = services.GetRequiredService<AuditWriter>();
        AuthResult<T>? result = null;
        try
        {
            if (rejection != null) return result = rejection.As<T>();
            if (client.ValidatedSession == null && operation.Audience == Audience.Tenant && operation.Route != "/scim/v2" &&
                services.GetService<SessionBearer>() != null &&
                await services.GetRequiredService<SessionReader>().NormalizeAsync(client) is { } conflict)
                return result = conflict.As<T>();
            var protection = services.GetRequiredService<AuthProtection>();
            var blocked = await protection.LimitAsync(client, operation.Recipient, operation);
            if (blocked != null) return result = blocked.As<T>();
            ct.ThrowIfCancellationRequested();
            var handler = services.GetRequiredService<THandler>();
            result = await execute(handler, client, ct);
            // Handlers own their transactions. Publish session and device changes only after commit.
            if (result.IsSuccess)
            {
                if (operation.Audience == Audience.Tenant && operation.Route != "/get-session" &&
                    client.ValidatedSession != null)
                    await services.GetRequiredService<SessionSlider>().TryRenewAsync(client);
                client.Publish();
            }
            return result;
        }
        catch (Auth.Core.Security.CounterUnavailableException)
        {
            return result = new(503, default, "SECURITY_COUNTER_UNAVAILABLE");
        }
        catch (ProvisioningUnavailableException)
        {
            return result = new(503, default, "PROVISIONING_UNAVAILABLE");
        }
        finally
        {
            await audit.RecordAsync(operation, client, result ?? new(ct.IsCancellationRequested ? 499 : 500, default));
        }
    }
}
