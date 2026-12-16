using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;

namespace Auth.AspNetCore;

internal sealed class ProvisioningPipeline(AuthDb db, IEnumerable<IUserProvisioningHooks> handlers,
    ILogger<ProvisioningPipeline> logger) : IProvisioningPipeline
{
    private readonly IUserProvisioningHooks? hooks = handlers.SingleOrDefault();

    private async ValueTask<T> InvokeAsync<T>(Func<ValueTask<T>> invoke, CancellationToken ct)
    {
        try { return await invoke(); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            logger.LogError("Provisioning hook failed with {ErrorType}", error.GetType().Name);
            throw new ProvisioningUnavailableException();
        }
    }

    public async Task<IdentityResolution> ResolveAsync(ProvisioningRequest input, CancellationToken ct) =>
        hooks == null ? IdentityResolution.Default :
        await InvokeAsync(() => hooks.ResolveAsync(input, ct), ct) ?? IdentityResolution.Reject;

    public async Task<AuthResult<T>> RunAsync<T>(ProvisioningRequest input, Guid? existing,
        Func<string, Task<(Guid UserId, AuthResult<T> Result)>> save, CancellationToken ct)
    {
        if (hooks == null) return (await save(input.Name)).Result;
        var name = input.Name;
        if (existing == null)
        {
            name = await InvokeAsync(() => hooks.BeforeCreateAsync(input, ct), ct);
            if (string.IsNullOrWhiteSpace(name) || name.Length > 200) return new(403, default);
            name = name.Trim();
        }

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var (id, result) = await save(name);
        if (!result.IsSuccess) return result;
        if (id == Guid.Empty || existing.HasValue && id != existing || input.TenantId != db.Current!.Id)
            return new(403, default);
        if (!await InvokeAsync(() => hooks.BeforeCommitAsync(input with { Name = name }, id, existing == null,
                transaction.GetDbTransaction(), ct), ct)) return new(403, default);
        await transaction.CommitAsync(ct);
        return result;
    }
}

internal sealed class ProvisioningUnavailableException : Exception;
