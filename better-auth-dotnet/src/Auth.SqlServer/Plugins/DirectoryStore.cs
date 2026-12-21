using System.Text.Json;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed partial class DirectoryStore(AuthDb db, IEnumerable<IUserProvisioningHooks> hooks, TimeProvider clock,
    DirectoryRoles roles, IEnumerable<IScimPermissionReconciler> reconcilers) : IDirectoryStore
{
    private IQueryable<DirectoryUser> Users(string directory) =>
        db.Set<DirectoryUser>().Where(x => x.Directory == directory && !x.Deleted);
    private IQueryable<DirectoryGroup> Groups(string directory) =>
        db.Set<DirectoryGroup>().Where(x => x.Directory == directory);
    private IQueryable<DirectoryMember> Members(string directory) =>
        db.Set<DirectoryMember>().Where(x => x.Directory == directory);

    private static string Version(byte[] version) => "W/\"" + Convert.ToBase64String(version) + "\"";
    private static DirectoryEntry UserEntry(DirectoryUser u) => new(u.UserId, u.Email, u.DisplayName,
        u.ExternalId, u.Active, [], u.Created, u.Modified, Version(u.Version),
        new(u.EmployeeNumber, u.CostCenter, u.Organization, u.Division, u.Department, u.GivenName, u.FamilyName, u.Title, u.UserType, u.Locale, u.PreferredLanguage, u.Timezone,
            u.Manager, u.AttributesJson == null ? null : JsonSerializer.Deserialize<DirectoryAttributes>(u.AttributesJson)));

    private async Task<DirectoryEntry[]> GroupEntries(string directory, DirectoryGroup[] groups, CancellationToken ct)
    {
        var ids = groups.Select(g => g.Id).ToArray();
        var members = (await Members(directory).Where(m => ids.Contains(m.GroupId)).OrderBy(m => m.UserId)
            .ToArrayAsync(ct)).ToLookup(m => m.GroupId, m => m.UserId);
        return groups.Select(g => new DirectoryEntry(g.Id, null, g.DisplayName, g.ExternalId, true,
            members[g.Id].ToArray(), g.Created, g.Modified, Version(g.Version))).ToArray();
    }

    public async Task<DirectoryEntry?> FindAsync(string directory, bool groups, Guid id, CancellationToken ct)
    {
        if (groups)
            return (await GroupEntries(directory, await Groups(directory).Where(g => g.Id == id).ToArrayAsync(ct), ct)).SingleOrDefault();
        return await Users(directory).SingleOrDefaultAsync(u => u.UserId == id, ct) is { } user ? UserEntry(user) : null;
    }

    public async Task<(int Total, DirectoryEntry[] Rows)> ListAsync(string directory, DirectoryQuery q, CancellationToken ct)
    {
        if (q.Groups)
        {
            var groups = Groups(directory);
            foreach (var term in q.Criteria)
            {
                if (term.Field == "displayname") groups = groups.Where(g => g.DisplayName == term.Value);
                if (term.Field == "externalid") groups = groups.Where(g => g.ExternalId == term.Value);
                if (term.Field == "id") groups = groups.Where(g => g.Id == Guid.Parse(term.Value!));
            }
            return (await groups.CountAsync(ct), await GroupEntries(directory,
                await groups.OrderBy(g => g.Id).Skip(q.Skip).Take(q.Take).ToArrayAsync(ct), ct));
        }
        var users = Users(directory);
        foreach (var term in q.Criteria)
        {
            if (term.Field is "emails.value" or "emails.work.value")
            {
                var work = term.Field == "emails.work.value";
                var matches = db.Database.SqlQuery<Guid>($"""
                    SELECT s.UserId AS [Value] FROM auth.ScimUsers s
                    CROSS APPLY OPENJSON(s.AttributesJson, '$.Emails')
                        WITH (Email nvarchar(254) '$.Value', Kind nvarchar(256) '$.Type') e
                    WHERE s.TenantId = {db.Current!.Id} AND s.Directory = {directory}
                        AND e.Email = {term.Value} AND ({work} = 0 OR e.Kind = 'work')
                    """);
                users = users.Where(u => matches.Contains(u.UserId) ||
                    !work && u.AttributesJson == null && u.Email == term.Value);
            }
            if (term.Field == "username") users = users.Where(u => u.Email == term.Value);
            if (term.Field == "externalid") users = users.Where(u => u.ExternalId == term.Value);
            if (term.Field == "displayname") users = users.Where(u => u.DisplayName == term.Value);
            if (term.Field == "active") users = users.Where(u => u.Active == (term.Value == "true"));
            if (term.Field == "id") users = users.Where(u => u.UserId == Guid.Parse(term.Value!));
            if (term.Field == "employeenumber") users = users.Where(u => u.EmployeeNumber == term.Value);
            if (term.Field == "costcenter") users = users.Where(u => u.CostCenter == term.Value);
            if (term.Field == "organization") users = users.Where(u => u.Organization == term.Value);
            if (term.Field == "division") users = users.Where(u => u.Division == term.Value);
            if (term.Field == "department") users = users.Where(u => u.Department == term.Value);
            if (term.Field == "givenname") users = users.Where(u => u.GivenName == term.Value);
            if (term.Field == "familyname") users = users.Where(u => u.FamilyName == term.Value);
            if (term.Field == "title") users = users.Where(u => u.Title == term.Value);
            if (term.Field == "usertype") users = users.Where(u => u.UserType == term.Value);
            if (term.Field == "locale") users = users.Where(u => u.Locale == term.Value);
            if (term.Field == "preferredlanguage") users = users.Where(u => u.PreferredLanguage == term.Value);
            if (term.Field == "timezone") users = users.Where(u => u.Timezone == term.Value);
            if (term.Field == "manager.value") users = users.Where(u => u.Manager == Guid.Parse(term.Value));
        }
        return (await users.CountAsync(ct), (await users.OrderBy(u => u.UserId).Skip(q.Skip).Take(q.Take)
            .ToArrayAsync(ct)).Select(UserEntry).ToArray());
    }

    public async Task<DirectoryEntry?> FindSourceAsync(string directory, string externalId, CancellationToken ct) =>
        await db.Set<DirectoryUser>().AsNoTracking().SingleOrDefaultAsync(u =>
            u.Directory == directory && u.ExternalId == externalId, ct) is { } user ? UserEntry(user) : null;

    public async Task<AuthResult<DirectoryEntry>> SaveAsync(string directory, DirectoryEntry entry, DirectoryWrite write,
        CancellationToken ct)
    {
        await using var transaction = db.Database.CurrentTransaction == null ? await db.Database.BeginTransactionAsync(ct) : null;
        if (!await LockPermissionsAsync(ct)) return new(503, null);
        if (write.ManagedCredential is Guid credential &&
            (await LockAsync(directory, ct) is not { Disabled: null } ||
             !await Active(clock.GetUtcNow()).AnyAsync(c => c.Directory == directory && c.Id == credential, ct)))
            return new(401, null);
        AuthResult<DirectoryEntry> result;
        if (entry.UserName == null)
        {
            var previous = reconciler == null ? [] : await Members(directory).Where(m => m.GroupId == entry.Id)
                .Select(m => m.UserId).ToArrayAsync(ct);
            var status = await GroupAsync(directory, entry, write.Delete, ct);
            if (status >= 400) return new(status, null);
            await db.SaveChangesAsync(ct);
            if (reconciler != null)
            {
                var affected = previous.Union(write.Delete ? [] : entry.Members).Order().ToArray();
                var outcome = await ReconcileAsync(affected, ct);
                if (outcome != 200) return new(outcome, null);
            }
            result = new(status, write.Delete ? null : await FindAsync(directory, true, entry.Id, ct));
        }
        else result = await UserAsync(directory, entry, write, ct);
        if (result.IsSuccess && transaction != null) await transaction.CommitAsync(ct);
        return result;
    }

    private async Task<int> GroupAsync(string directory, DirectoryEntry e, bool delete, CancellationToken ct)
    {
        var row = await Groups(directory).SingleOrDefaultAsync(g => g.Id == e.Id, ct);
        if (e.Version == null)
            row = db.Set<DirectoryGroup>().Add(new() { TenantId = db.Current!.Id, Directory = directory,
                Id = e.Id, Created = e.Created, DisplayName = e.DisplayName }).Entity;
        else if (row == null || Version(row.Version) != e.Version) return 412;
        if (delete)
        {
            db.Remove(row);
            return 204;
        }
        if (e.Members.Length != 0 && await Users(directory).CountAsync(x => e.Members.Contains(x.UserId), ct) != e.Members.Length)
            return 400;
        row.DisplayName = e.DisplayName;
        row.ExternalId = e.ExternalId;
        row.Modified = e.Modified;
        db.Entry(row).Property(g => g.Modified).IsModified = e.Version != null;
        var current = await Members(directory).Where(m => m.GroupId == e.Id).ToArrayAsync(ct);
        db.RemoveRange(current.Where(m => !e.Members.Contains(m.UserId)));
        foreach (var id in e.Members.Except(current.Select(m => m.UserId)))
            db.Add(new DirectoryMember { TenantId = row.TenantId, Directory = directory, UserId = id, GroupId = e.Id });
        return e.Version == null ? 201 : 200;
    }
}
