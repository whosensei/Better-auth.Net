using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

internal sealed partial class DirectoryStore : IScimConnectionStore
{
    private DbSet<ScimConnectionRow> Connections => db.Set<ScimConnectionRow>();
    private DbSet<ScimCredentialRow> Credentials => db.Set<ScimCredentialRow>();
    private Task<ScimConnectionRow?> LockAsync(string id, CancellationToken ct) =>
        Connections.FromSql($"""
            SELECT * FROM auth.ScimConnections WITH (UPDLOCK, ROWLOCK)
            WHERE TenantId = {db.Current!.Id} AND Id = {id}
            """).SingleOrDefaultAsync(ct);

    private static ScimConnection Summary(ScimConnectionRow row) =>
        new(row.Id, row.Name, row.Domain, row.Created, row.Disabled, row.Completed);

    private void Record(string directory, string action, Guid actor, DateTimeOffset now, Guid? credential = null) =>
        db.Add(new ScimEventRow { TenantId = db.Current!.Id, Directory = directory, Action = action,
            Actor = actor, Created = now, Credential = credential });

    private void Issue(string directory, ScimCredential credential, string digest) =>
        Credentials.Add(new() { TenantId = db.Current!.Id, Directory = directory, Id = credential.Id,
            Scopes = string.Join(' ', credential.Scopes), Digest = digest, Created = credential.Created,
            Expires = credential.Expires });

    private IQueryable<ScimCredentialRow> Active(DateTimeOffset now) =>
        Credentials.Where(c => c.Revoked == null && c.Expires > now);

    public async Task<ScimPrincipal?> AuthenticateAsync(string digest, DateTimeOffset now, CancellationToken ct)
    {
        var match = await (from grant in Active(now)
                           join connection in Connections on grant.Directory equals connection.Id
                           where grant.Digest == digest && connection.Disabled == null
                           select new { grant.Id, grant.Directory, connection.Domain, grant.Scopes, grant.LastUsed })
            .SingleOrDefaultAsync(ct);
        if (match == null) return null;
        var cutoff = now.AddMinutes(-5);
        if (match.LastUsed == null || match.LastUsed <= cutoff)
            await Active(now).Where(c => c.Id == match.Id && (c.LastUsed == null || c.LastUsed <= cutoff))
                .ExecuteUpdateAsync(u => u.SetProperty(c => c.LastUsed, now), ct);
        return new(match.Directory, match.Domain, match.Id, match.Scopes.Split(' '));
    }

    public async Task<AuthResult<ScimConnection>> CreateAsync(ScimConnection connection, Guid requestId,
        ScimCredential credential, string digest, Guid actor, CancellationToken ct)
    {
        Connections.Add(new() { TenantId = db.Current!.Id, Id = connection.Id, RequestId = requestId,
            Name = connection.Name, Domain = connection.Domain, Created = connection.Created });
        Issue(connection.Id, credential, digest);
        Record(connection.Id, "created", actor, connection.Created, credential.Id);
        await db.SaveChangesAsync(ct);
        return new(201, connection);
    }

    public async Task<ScimConnection[]> ListAsync(CancellationToken ct) =>
        (await Connections.AsNoTracking().OrderBy(c => c.Created).ThenBy(c => c.Id).ToArrayAsync(ct))
            .Select(Summary).ToArray();

    public Task<string?> DomainAsync(string id, CancellationToken ct) =>
        Connections.Where(c => c.Id == id).Select(c => c.Domain).SingleOrDefaultAsync(ct);

    public async Task<ScimConnectionDetail?> GetAsync(string id, CancellationToken ct)
    {
        var connection = await Connections.AsNoTracking().SingleOrDefaultAsync(c => c.Id == id, ct);
        if (connection == null) return null;
        var rows = await Credentials.Where(c => c.Directory == id).OrderBy(c => c.Created).ThenBy(c => c.Id)
            .Select(c => new { c.Id, c.Scopes, c.Created, c.Expires, c.Revoked, c.LastUsed }).ToArrayAsync(ct);
        return new(Summary(connection), rows.Select(c => new ScimCredential(c.Id, c.Scopes.Split(' '),
            c.Created, c.Expires, c.Revoked, c.LastUsed)).ToArray());
    }

    public async Task<ScimConnectionEvent[]?> EventsAsync(string id, long after, CancellationToken ct)
    {
        if (!await Connections.AnyAsync(c => c.Id == id, ct)) return null;
        return await db.Set<ScimEventRow>().Where(e => e.Directory == id && e.Sequence > after)
            .OrderBy(e => e.Sequence).Take(100)
            .Select(e => new ScimConnectionEvent(e.Sequence, e.Action, e.Actor, e.Credential, e.Created)).ToArrayAsync(ct);
    }

    public async Task<AuthResult<ScimConnection>> RenameAsync(string id, string name, Guid actor,
        DateTimeOffset now, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        if (await LockAsync(id, ct) is not { } row) return new(404, null);
        if (row.Disabled != null) return new(409, null);
        row.Name = name;
        Record(id, "renamed", actor, now);
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return new(200, Summary(row));
    }

    public async Task<AuthResult<ScimConnection>> RotateAsync(string id, ScimCredential credential, string digest,
        Guid? replace, int limit, Guid actor, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        if (await LockAsync(id, ct) is not { } row) return new(404, null);
        if (row.Disabled != null) return new(409, null);
        var now = clock.GetUtcNow();
        if (credential.Expires <= now) return new(400, null);
        var active = Active(now).Where(c => c.Directory == id);
        if (replace is Guid previous)
        {
            if (await active.Where(c => c.Id == previous)
                .ExecuteUpdateAsync(u => u.SetProperty(c => c.Revoked, now), ct) != 1) return new(404, null);
            Record(id, "revoked", actor, now, previous);
        }
        if (await active.CountAsync(ct) >= limit) return new(409, null, "SCIM_CREDENTIAL_LIMIT");
        Issue(id, credential, digest);
        Record(id, "rotated", actor, now, credential.Id);
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return new(201, Summary(row));
    }

    public async Task<AuthResult<Confirmation>> RevokeAsync(string id, Guid credential, Guid actor,
        DateTimeOffset now, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        if (await LockAsync(id, ct) == null) return new(404, null);
        var grant = await Credentials.SingleOrDefaultAsync(c => c.Id == credential && c.Directory == id, ct);
        if (grant == null) return new(404, null);
        if (grant.Revoked == null)
        {
            grant.Revoked = now;
            Record(id, "revoked", actor, now, credential);
            await db.SaveChangesAsync(ct);
        }
        await transaction.CommitAsync(ct);
        return new(200, new());
    }

    public async Task<AuthResult<ScimConnection>> DecommissionAsync(string id, Guid actor, DateTimeOffset now,
        CancellationToken ct)
    {
        // Persist the terminal decision independently of host reconciliation failures.
        await using (var transaction = await db.Database.BeginTransactionAsync(ct))
        {
            if (!await LockPermissionsAsync(ct)) return new(503, null);
            if (await LockAsync(id, ct) is not { } row) return new(404, null);
            if (row.Completed != null) return new(200, Summary(row));
            if (row.Disabled == null)
            {
                row.Disabled = now;
                await Credentials.Where(c => c.Directory == id && c.Revoked == null)
                    .ExecuteUpdateAsync(u => u.SetProperty(c => c.Revoked, now), ct);
                Record(id, "disabled", actor, now);
                await db.SaveChangesAsync(ct);
            }
            await transaction.CommitAsync(ct);
        }

        while (true)
        {
            db.ChangeTracker.Clear();
            await using var transaction = await db.Database.BeginTransactionAsync(ct);
            if (!await LockPermissionsAsync(ct)) return new(503, null);
            var row = (await LockAsync(id, ct))!;
            if (row.Completed != null) return new(200, Summary(row));
            var batch = await Users(id).OrderBy(u => u.UserId).Select(u => u.UserId).Take(50).ToArrayAsync(ct);
            foreach (var userId in batch)
            {
                var source = await Users(id).SingleAsync(u => u.UserId == userId, ct);
                var result = await UserAsync(id, UserEntry(source) with { Modified = now }, new(Delete: true), ct);
                if (!result.IsSuccess) return new(result.StatusCode, null, result.ErrorCode);
            }
            if (batch.Length < 50)
            {
                await Groups(id).ExecuteDeleteAsync(ct);
                await db.Set<DirectoryUser>().Where(u => u.Directory == id && u.ManagesProfile)
                    .ExecuteUpdateAsync(u => u.SetProperty(x => x.ManagesProfile, false), ct);
                row.Completed = clock.GetUtcNow();
                Record(id, "completed", actor, row.Completed.Value);
                await db.SaveChangesAsync(ct);
            }
            await transaction.CommitAsync(ct);
            if (row.Completed != null) return new(200, Summary(row));
        }
    }
}
