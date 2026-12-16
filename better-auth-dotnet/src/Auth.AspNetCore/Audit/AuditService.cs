namespace Auth.AspNetCore;

internal sealed class AuditService(OperationRunner runner) : IAuditService
{
    public Task<AuthResult<AuditPage>> SearchAsync(AuditQuery query, CancellationToken cancellation = default) =>
        runner.RunAsync<AuditSearch, AuditPage>(
            new(query.Tenant == null ? Audience.Administrator : Audience.InactiveWorkspace,
                "/audit/search", Write: false, Slug: query.Tenant),
            (handler, _, ct) => handler.SearchAsync(query, ct), cancellation);
}
