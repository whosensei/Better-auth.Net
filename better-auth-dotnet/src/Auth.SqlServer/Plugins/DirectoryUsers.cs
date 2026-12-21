using System.Text.Json;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Auth.SqlServer;

internal sealed partial class DirectoryStore
{
    private async Task<AuthResult<DirectoryEntry>> UserAsync(string directory, DirectoryEntry e, DirectoryWrite write,
        CancellationToken ct)
    {
        var sources = db.Set<DirectoryUser>().Where(u => u.UserId == e.Id);
        var create = e.Version == null && !write.Adopt;
        // Serialize source changes for one account, including concurrent final-source removals.
        var user = create ? new User { TenantId = db.Current!.Id, Id = e.Id, Email = e.UserName!,
            Name = e.DisplayName, EmailVerified = true } :
            await db.Users.FromSql($"""
                SELECT * FROM auth.Users WITH (UPDLOCK, ROWLOCK)
                WHERE TenantId = {db.Current!.Id} AND Id = {e.Id}
                """).SingleOrDefaultAsync(ct);
        if (user == null) return new(write.Adopt ? 403 : 412, null);
        var row = await sources.SingleOrDefaultAsync(u => u.Directory == directory, ct);
        var previous = row == null ? null : UserEntry(row);
        var others = sources.Where(u => u.Directory != directory);
        var hasOther = await others.AnyAsync(ct);
        var otherActive = hasOther && await db.ActiveAssignments.AnyAsync(u => u.UserId == e.Id && u.Directory != directory, ct);
        if (e.Version == null)
        {
            if (row != null) return new(409, null);
            if (write.Adopt && (user.Email != e.UserName || user.SuspendedUntil > e.Modified ||
                user.CreatedByPlatformAdminId == null && !hasOther || string.IsNullOrWhiteSpace(e.ExternalId)))
                return new(403, null);
            row = db.Set<DirectoryUser>().Add(new()
            {
                TenantId = user.TenantId, Directory = directory, Email = e.UserName!, DisplayName = e.DisplayName,
                User = user, UserId = user.Id, Created = e.Created, CreatedAccount = create,
                ManagesProfile = create || write.ManageLinkedProfile
            }).Entity;
        }
        else if (row == null || Version(row.Version) != e.Version || row.Deleted && !write.Reprovision)
            return new(412, null);

        if (write.Reprovision && (row.Active || row.ExternalId == null || row.ExternalId != e.ExternalId))
            return new(409, null);
        if (!write.Delete && row.ExternalId != null && row.ExternalId != e.ExternalId)
            return new(400, null, "mutability");
        if (!write.Delete && await db.Users.AnyAsync(u => u.Id != e.Id && u.Email == e.UserName, ct))
            return new(409, null);
        if (!write.Delete && e.Profile?.Manager is Guid manager && (manager == e.Id ||
            !await Users(directory).AnyAsync(u => u.UserId == manager, ct))) return new(400, null);

        var removed = write.Delete && write.PurgeCreatedAccount && row.CreatedAccount && !hasOther;
        var changedEmail = row.Email != e.UserName || row.ManagesProfile && user.Email != e.UserName;
        if ((write.Adopt && !hasOther) || write.Delete || (row.Active && !e.Active) || changedEmail)
            await RevokeAsync(user, directory, !otherActive || changedEmail && row.ManagesProfile, ct);

        if (write.Delete)
        {
            await Users(directory).Where(u => u.Manager == e.Id)
                .ExecuteUpdateAsync(set => set.SetProperty(u => u.Manager, (Guid?)null).SetProperty(u => u.Modified, e.Modified), ct);
            await Members(directory).Where(m => m.UserId == e.Id).ExecuteDeleteAsync(ct);
            if (removed) db.Users.Remove(user);
            else
            {
                row.Deleted = true;
                row.Active = false;
                row.Manager = null;
            }
        }
        else
        {
            row.Deleted = false;
            ApplyProfile(row, e);
            if (row.ManagesProfile)
            {
                if (user.Email != e.UserName) user.EmailVerified = false;
                user.Email = e.UserName!;
                user.Name = e.DisplayName;
            }
        }
        row.Modified = e.Modified;
        if (!removed && !create && !write.Adopt) db.Entry(row).Property(u => u.Modified).IsModified = true;
        await db.SaveChangesAsync(ct);
        var current = write.Delete ? null : UserEntry(row);
        if (hooks.SingleOrDefault() is { } handler)
        {
            var active = await db.ActiveAssignments.Where(u => u.UserId == e.Id)
                .OrderBy(u => u.Directory).Select(u => u.Directory).ToArrayAsync(ct);
            var change = new DirectoryChange(user.TenantId, directory, user.Id, previous, current,
                row.ManagesProfile, write.Reprovision, removed, active);
            try
            {
                if (!await handler.ReconcileDirectoryAsync(change, db.Database.CurrentTransaction!.GetDbTransaction(), ct))
                    return new(403, null);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception) { return new(503, null); }
        }
        var outcome = await ReconcileAsync([e.Id], ct);
        if (outcome != 200) return new(outcome, null);
        return new(write.Delete ? 204 : e.Version == null || write.Reprovision ? 201 : 200, current);
    }

    private async Task RevokeAsync(User user, string directory, bool all, CancellationToken ct)
    {
        var sessions = db.Sessions.Where(s => s.UserId == user.Id);
        if (!all) sessions = sessions.Where(s => s.Directory == directory);
        await sessions.ExecuteDeleteAsync(ct);
        await db.TwoFactorStates.Where(s => s.UserId == user.Id && s.ChallengeHash != null)
            .ExecuteUpdateAsync(set => set.SetProperty(s => s.ChallengeHash, (string?)null), ct);
        if (!all) return;
        user.CredentialVersion = Guid.NewGuid();
        user.DeviceTrustVersion = Guid.NewGuid();
        await db.Set<ApiCredential>().Where(k => k.UserId == user.Id).ExecuteDeleteAsync(ct);
    }

    private static void ApplyProfile(DirectoryUser row, DirectoryEntry e)
    {
        row.Email = e.UserName!;
        row.DisplayName = e.DisplayName;
        row.ExternalId = e.ExternalId;
        row.Active = e.Active;
        row.Manager = e.Profile?.Manager;
        row.EmployeeNumber = e.Profile?.EmployeeNumber;
        row.CostCenter = e.Profile?.CostCenter;
        row.Organization = e.Profile?.Organization;
        row.Division = e.Profile?.Division;
        row.Department = e.Profile?.Department;
        row.GivenName = e.Profile?.GivenName;
        row.FamilyName = e.Profile?.FamilyName;
        row.AttributesJson = e.Profile?.Attributes is { } attributes ? JsonSerializer.Serialize(attributes) : null;
        row.Title = e.Profile?.Title;
        row.UserType = e.Profile?.UserType;
        row.Locale = e.Profile?.Locale;
        row.PreferredLanguage = e.Profile?.PreferredLanguage;
        row.Timezone = e.Profile?.Timezone;
    }
}
