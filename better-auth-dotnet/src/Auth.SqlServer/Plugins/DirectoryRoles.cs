using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.Core.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Auth.SqlServer;

// The membership rows are the source of truth for both authorization and host reconciliation.
internal sealed class DirectoryRoles(AuthDb db, IEnumerable<IScimGroupPolicy> policies) : IDirectoryRoleReader
{
    public async Task<IReadOnlyCollection<string>> ReadAsync(TenantUser subject, CancellationToken cancellation)
    {
        if (db.Current?.Id != subject.TenantId || subject.UserId == Guid.Empty) return [];
        var users = await ResolveAsync([subject.UserId], cancellation);
        return users.Single().Roles;
    }

    internal async Task<ScimUserRoles[]> ResolveAsync(Guid[] users, CancellationToken ct)
    {
        var policy = policies.SingleOrDefault();
        var result = new List<ScimUserRoles>();
        foreach (var batch in users.Chunk(250))
        {
            var sources = new Dictionary<Guid,List<ScimGroupRole>>();
            if (policy != null)
            {
                var rows = await (
                    from member in db.Set<DirectoryMember>()
                    join user in db.ActiveAssignments on new { member.Directory, member.UserId }
                        equals new { user.Directory, user.UserId }
                    join connection in db.Set<ScimConnectionRow>() on member.Directory equals connection.Id into managed
                    from connection in managed.DefaultIfEmpty()
                    where batch.Contains(member.UserId)
                    orderby member.UserId, member.Directory, member.GroupId
                    select new { member.UserId, member.Directory, member.GroupId, Domain = connection == null ? null : connection.Domain })
                    .ToArrayAsync(ct);
                foreach (var row in rows)
                {
                    foreach (var role in policy.Roles(row.Directory, row.GroupId, row.Domain))
                    {
                        if (!sources.TryGetValue(row.UserId, out var grants)) sources[row.UserId] = grants = [];
                        grants.Add(new(row.Directory, row.GroupId, role));
                    }
                }
            }
            // A removed member still needs an explicit empty replacement.
            foreach (var id in batch) result.Add(new(id, sources.GetValueOrDefault(id) ?? []));
        }
        return result.ToArray();
    }
}

internal sealed partial class DirectoryStore
{
    private readonly IScimPermissionReconciler? reconciler = reconcilers.SingleOrDefault();

    // A host may replace its entire SCIM role set. Serialize those snapshots across directories.
    private async Task<bool> LockPermissionsAsync(CancellationToken ct)
    {
        if (reconciler == null) return true;
        var resource = "auth.scim.roles." + db.Current!.Id.ToString("N");
        var status = await db.Database.SqlQuery<int>($"""
            DECLARE @status int;
            EXEC @status = sys.sp_getapplock @Resource={resource}, @LockMode='Exclusive',
                @LockOwner='Transaction', @LockTimeout=10000;
            SELECT @status AS [Value];
            """).ToArrayAsync(ct);
        return status.Single() >= 0;
    }

    private async Task<int> ReconcileAsync(Guid[] ids, CancellationToken ct)
    {
        if (reconciler == null || ids.Length == 0) return 200;
        try
        {
            var users = await roles.ResolveAsync(ids, ct);
            var transaction = db.Database.CurrentTransaction!.GetDbTransaction();
            return await reconciler.ReconcileAsync(db.Current!.Id, users, transaction, ct) ? 200 : 403;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { return 503; }
    }

    public async Task<AuthResult<ScimReconciliation>> ReconcilePermissionsAsync(Guid? after, CancellationToken ct)
    {
        if (reconciler == null) return new(409, null, "SCIM_RECONCILER_MISSING");
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        if (!await LockPermissionsAsync(ct)) return new(503, null);
        var users = db.Set<DirectoryUser>().Select(u => u.UserId).Distinct();
        if (after is Guid cursor) users = users.Where(id => id.CompareTo(cursor) > 0);
        var page = await users.OrderBy(id => id).Take(101).ToArrayAsync(ct);
        var ids = page.Take(100).ToArray();
        var status = await ReconcileAsync(ids, ct);
        if (status != 200) return new(status, null);
        await transaction.CommitAsync(ct);
        return new(200, new(ids.Length, page.Length > 100 ? ids[^1] : null));
    }
}
