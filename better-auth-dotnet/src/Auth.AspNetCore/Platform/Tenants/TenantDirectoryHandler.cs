using Auth.Core;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class TenantDirectoryHandler(
    AuthDb db, IEnumerable<IEnterpriseProvisioningPolicy> enterprise)
{
    internal async Task<AuthResult<IReadOnlyList<TenantSummary>>> ListAsync(CancellationToken cancellation, int offset = 0) =>
        new(200, await db.Tenants.AsNoTracking().OrderBy(t => t.Slug).Skip(Math.Max(0, offset)).Take(100)
            .Select(t => new TenantSummary(t.Id, t.Slug, t.Active)).ToArrayAsync(cancellation));

    internal Task<AuthResult<TenantSettings>> GetAsync() =>
        Task.FromResult(new AuthResult<TenantSettings>(200, TenantPolicyMapper.Read(db.Current!, enterprise)));

    internal Task<AuthResult<TenantSettings>> SuspendAsync(CancellationToken cancellation) =>
        SetActiveAsync(false, cancellation);

    internal Task<AuthResult<TenantSettings>> ReactivateAsync(CancellationToken cancellation) =>
        SetActiveAsync(true, cancellation);

    private async Task<AuthResult<TenantSettings>> SetActiveAsync(bool active, CancellationToken cancellation)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(cancellation);
        db.Current!.Active = active;
        try
        {
            await db.SaveChangesAsync(cancellation);
            if (!active)
            {
                await db.Users.ExecuteUpdateAsync(set => set
                    .SetProperty(u => u.CredentialVersion, u => Guid.NewGuid())
                    .SetProperty(u => u.DeviceTrustVersion, u => Guid.NewGuid()), cancellation);
                await db.Sessions.ExecuteDeleteAsync(cancellation);
                await db.SocialRequests.ExecuteDeleteAsync(cancellation);
            }
            await transaction.CommitAsync(cancellation);
            return new(200, TenantPolicyMapper.Read(db.Current!, enterprise));
        }
        catch (DbUpdateConcurrencyException) { return new(409, null); }
    }
}
