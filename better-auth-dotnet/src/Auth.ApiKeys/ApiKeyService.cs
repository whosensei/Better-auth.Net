namespace Auth.ApiKeys;

internal sealed class ApiKeyService(IPluginRunner runner) : IApiKeyService
{
    private Task<AuthResult<T>> Owner<T>(string operation, Func<KeyHandler, Guid, CancellationToken, Task<AuthResult<T>>> action,
        CancellationToken ct) => runner.RunAsync<KeyHandler,T>(new("/api-key/" + operation, operation is not ("list" or "get")),
        async (handler, client, token) =>
        {
            if (client.HasAuthorization || await client.CurrentAsync() is not { } session) return new(401, default);
            if (!session.User.EmailVerified) return new(403, default);
            var result = await action(handler, session.User.Id, token);
            if (result.Value is ApiKeyIssued issued) client.Audit.ResourceId = issued.Info.Id;
            if (result.Value is ApiKeyInfo info) client.Audit.ResourceId = info.Id;
            return result;
        }, ct);

    public Task<AuthResult<ApiKeyIssued>> CreateAsync(ApiKeyCreate input, CancellationToken cancellation) =>
        Owner("create", (handler, id, ct) => handler.CreateAsync(id, input, ct), cancellation);

    public Task<AuthResult<IReadOnlyList<ApiKeyInfo>>> ListAsync(Guid? organizationId, string? configId, CancellationToken cancellation) =>
        Owner("list", (handler, id, ct) => handler.ListAsync(id, organizationId, configId, ct), cancellation);

    public Task<AuthResult<ApiKeyInfo>> GetAsync(Guid id, CancellationToken cancellation) =>
        Owner("get", (handler, owner, ct) => handler.GetAsync(owner, id, ct), cancellation);

    public Task<AuthResult<ApiKeyInfo>> UpdateAsync(ApiKeyUpdate input, CancellationToken cancellation) =>
        Owner("update", (handler, id, ct) => handler.UpdateAsync(id, input, ct), cancellation);

    public Task<AuthResult<Confirmation>> DeleteAsync(Guid id, CancellationToken cancellation) =>
        Owner("delete", (handler, owner, ct) => handler.DeleteAsync(owner, id, ct), cancellation);

    public Task<AuthResult<int>> DeleteExpiredAsync(CancellationToken cancellation) =>
        Owner("delete-expired", (handler, id, ct) => handler.CleanAsync(id, ct), cancellation);

    public Task<AuthResult<ApiKeyPrincipal>> VerifyAsync(string key, string[] required, CancellationToken cancellation) =>
        runner.RunAsync<KeyHandler,ApiKeyPrincipal>(new("/api-key/verify", false), async (handler, client, ct) =>
        {
            var result = await handler.VerifyAsync(key, required, ct);
            client.Audit.UserId = result.Value?.UserId;
            client.Audit.ResourceId = result.Value?.KeyId;
            return result;
        }, cancellation);
}
