namespace Auth.AspNetCore;

internal sealed class TenantPolicyService(OperationRunner runner) : ITenantPolicyService
{
    public Task<AuthResult<TenantSettings>> UpdateSettingsAsync(string slug, TenantSettingsRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<TenantSettingsHandler, TenantSettings>(
            new(Audience.Workspace, "/tenants/{slug}/settings", Slug: slug),
            (handler, client, ct) => handler.UpdateAsync(input, ct), cancellation);

    public Task<AuthResult<TenantSettings>> UpdatePoliciesAsync(string slug, PolicyUpdate input, CancellationToken cancellation = default) =>
        runner.RunAsync<UpdatePoliciesHandler, TenantSettings>(
            new(Audience.Workspace, "/tenants/{slug}/policies", Slug: slug),
            (handler, client, ct) => handler.HandleAsync(input, ct), cancellation);
}
