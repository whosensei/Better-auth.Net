using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed class DirectoryStore(AuthDb db) : IDirectoryStore
{
    private IQueryable<DirectoryUser> Users(string directory) =>
        db.Set<DirectoryUser>().Include(x => x.User).Where(x => x.Directory == directory);
    private IQueryable<DirectoryGroup> Groups(string directory) =>
        db.Set<DirectoryGroup>().Where(x => x.Directory == directory);
    private IQueryable<DirectoryMember> Members(string directory) =>
        db.Set<DirectoryMember>().Where(x => x.Directory == directory);

    private static string Version(byte[] version) => "W/\"" + Convert.ToBase64String(version) + "\"";
    private static DirectoryEntry UserEntry(DirectoryUser u) => new(u.UserId, u.User.Email, u.User.Name,
        u.ExternalId, u.Active, [], u.Created, u.Modified, Version(u.Version),
        new(u.EmployeeNumber, u.CostCenter, u.Organization, u.Division, u.Department, u.GivenName, u.FamilyName, u.Title, u.UserType, u.Locale, u.PreferredLanguage, u.Timezone, u.Manager));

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
            if (term.Field == "username") users = users.Where(u => u.User.Email == term.Value);
            if (term.Field == "externalid") users = users.Where(u => u.ExternalId == term.Value);
            if (term.Field == "displayname") users = users.Where(u => u.User.Name == term.Value);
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

    public Task<AuthResult<DirectoryEntry>> SaveAsync(string directory, DirectoryEntry entry, bool delete, CancellationToken ct) =>
        PersistAsync(directory, entry, delete, false, ct);

    public Task<AuthResult<DirectoryEntry>> AdoptAsync(string directory, DirectoryEntry entry, CancellationToken ct) =>
        PersistAsync(directory, entry, false, true, ct);

    private async Task<AuthResult<DirectoryEntry>> PersistAsync(string directory, DirectoryEntry entry, bool delete,
        bool adopt, CancellationToken ct)
    {
        await using var transaction = db.Database.CurrentTransaction == null ? await db.Database.BeginTransactionAsync(ct) : null;
        var groups = entry.UserName == null;
        var status = groups ? await GroupAsync(directory, entry, delete, ct) : await UserAsync(directory, entry, delete, adopt, ct);
        if (status >= 400) return new(status, null);
        await db.SaveChangesAsync(ct);
        var saved = delete ? null : await FindAsync(directory, groups, entry.Id, ct);
        if (transaction != null) await transaction.CommitAsync(ct);
        return new(status, saved);
    }

    private async Task<int> UserAsync(string directory, DirectoryEntry e, bool delete, bool adopt, CancellationToken ct)
    {
        var row = await Users(directory).SingleOrDefaultAsync(u => u.UserId == e.Id, ct);
        if (e.Version == null)
        {
            User? user;
            if (adopt)
            {
                user = await db.Users.SingleOrDefaultAsync(u => u.Id == e.Id && u.Email == e.UserName &&
                    u.CreatedByPlatformAdminId != null && !(u.SuspendedUntil > e.Modified) &&
                    !db.Set<DirectoryUser>().Any(d => d.UserId == u.Id) &&
                    !db.Set<FederationIdentity>().Any(i => i.UserId == u.Id), ct);
                if (user == null || string.IsNullOrWhiteSpace(e.ExternalId)) return 403;
                // Require a fresh directory-backed session after the handover.
                e = e with { DisplayName = user.Name };
            }
            else user = new User { TenantId = db.Current!.Id, Id = e.Id, Email = e.UserName!,
                Name = e.DisplayName, EmailVerified = true };
            row = db.Set<DirectoryUser>().Add(new() { TenantId = user.TenantId, Directory = directory,
                User = user, UserId = user.Id, Created = e.Created }).Entity;
        }
        else if (row == null || Version(row.Version) != e.Version) return 412;
        if (delete)
        {
            await db.Set<DirectoryUser>().Where(u => u.Directory == directory && u.Manager == e.Id)
                .ExecuteUpdateAsync(set => set.SetProperty(u => u.Manager, (Guid?)null).SetProperty(u => u.Modified, e.Modified), ct);
            db.Users.Remove(row.User);
            return 204;
        }
        if (adopt || !e.Active || row.User.Email != e.UserName || row.ExternalId != e.ExternalId)
        {
            row.User.CredentialVersion = Guid.NewGuid();
            row.User.DeviceTrustVersion = Guid.NewGuid();
            await db.Sessions.Where(s => s.UserId == e.Id).ExecuteDeleteAsync(ct);
            await db.Set<ApiCredential>().Where(k => k.UserId == e.Id).ExecuteDeleteAsync(ct);
        }
        if (e.Profile?.Manager is Guid manager && (manager == e.Id ||
            !await Users(directory).AnyAsync(u => u.UserId == manager, ct))) return 400;
        row.Manager = e.Profile?.Manager;
        row.EmployeeNumber = e.Profile?.EmployeeNumber;
        row.CostCenter = e.Profile?.CostCenter;
        row.Organization = e.Profile?.Organization;
        row.Division = e.Profile?.Division;
        row.Department = e.Profile?.Department;
        row.GivenName = e.Profile?.GivenName;
        row.FamilyName = e.Profile?.FamilyName;
        row.Title = e.Profile?.Title;
        row.UserType = e.Profile?.UserType;
        row.Locale = e.Profile?.Locale;
        row.PreferredLanguage = e.Profile?.PreferredLanguage;
        row.Timezone = e.Profile?.Timezone;
        row.User.Email = e.UserName!;
        row.User.Name = e.DisplayName;
        row.ExternalId = e.ExternalId;
        row.Active = e.Active;
        row.Modified = e.Modified;
        db.Entry(row).Property(u => u.Modified).IsModified = e.Version != null;
        return e.Version == null ? 201 : 200;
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
