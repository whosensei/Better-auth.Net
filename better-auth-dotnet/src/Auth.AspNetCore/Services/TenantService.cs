namespace Auth.AspNetCore;

internal sealed class TenantService(OperationRunner runner) : ITenantService
{
    public Task<AuthResult<IReadOnlyList<TenantSummary>>> ListTenantsAsync(int offset = 0, CancellationToken cancellation = default) =>
        runner.RunAsync<TenantDirectoryHandler, IReadOnlyList<TenantSummary>>(
            new(Audience.Administrator, "/tenants", Write: false),
            (handler, client, ct) => handler.ListAsync(ct, offset), cancellation);

    public Task<AuthResult<CreatedTenant>> CreateTenantAsync(CreateTenantRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<CreateTenantHandler, CreatedTenant>(
            new(Audience.Administrator, "/tenants"),
            (handler, client, ct) => handler.HandleAsync(input, client), cancellation);

    public Task<AuthResult<TenantSettings>> GetTenantAsync(string slug, CancellationToken cancellation = default) =>
        runner.RunAsync<TenantDirectoryHandler, TenantSettings>(
            new(Audience.InactiveWorkspace, "/tenants/{slug}", Write: false, Slug: slug),
            (handler, client, ct) => handler.GetAsync(), cancellation);

    public Task<AuthResult<TenantSettings>> SuspendTenantAsync(string slug, CancellationToken cancellation = default) =>
        runner.RunAsync<TenantDirectoryHandler, TenantSettings>(
            new(Audience.Workspace, "/tenants/{slug}/suspend", Slug: slug),
            (handler, client, ct) => handler.SuspendAsync(ct), cancellation);

    public Task<AuthResult<TenantSettings>> ReactivateTenantAsync(string slug, CancellationToken cancellation = default) =>
        runner.RunAsync<TenantDirectoryHandler, TenantSettings>(
            new(Audience.InactiveWorkspace, "/tenants/{slug}/reactivate", Slug: slug),
            (handler, client, ct) => handler.ReactivateAsync(ct), cancellation);
}
