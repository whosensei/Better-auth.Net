using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class ImpersonationHandler(AuthDb db, SessionReader sessions, TimeProvider clock)
{
    internal async Task<AuthResult<CurrentSession>> StartAsync(Guid id, OperationContext client)
    {
        var admin = client.Administrator!;
        var ct = client.Cancellation;
        var now = clock.GetUtcNow();
        var user = await db.Users.SingleOrDefaultAsync(u => u.Id == id, ct);
        if (user == null) return new(404, null);
        if (user.SuspendedUntil > now) return new(403, null);
        var session = new Session
        {
            TenantId = user.TenantId, UserId = id, User = user, CreatedAt = now, LastSeenAt = now,
            ExpiresAt = admin.ExpiresAt < now.AddMinutes(15) ? admin.ExpiresAt : now.AddMinutes(15),
            PlatformSessionHash = admin.TokenHash, ImpersonatedBy = admin.AdminId,
            CredentialVersion = user.CredentialVersion, TokenHash = OpaqueToken.Hash(OpaqueToken.Generate()),
            UserAgent = "Administrator impersonation"
        };
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await db.Sessions.Where(s => s.PlatformSessionHash == admin.TokenHash && s.ExpiresAt <= now).ExecuteDeleteAsync(ct);
        db.Sessions.Add(session);
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException error) when (error.IsUniqueConflict()) { return new(409, null); }
        await transaction.CommitAsync(ct);
        client.Audit.Issued = true;
        return Result(session, client);
    }

    internal async Task<AuthResult<CurrentSession>> CurrentAsync(OperationContext client)
    {
        var session = await sessions.Active().Include(s => s.User).SingleOrDefaultAsync(
            s => s.PlatformSessionHash == client.Administrator!.TokenHash, client.Cancellation);
        return session == null ? new(404, null) : Result(session, client);
    }

    private static AuthResult<CurrentSession> Result(Session session, OperationContext client)
    {
        client.Audit.ResourceId = session.Id;
        client.Audit.UserId = session.UserId;
        return new(200, new(ProfileMapping.Profile(session.User), ProfileMapping.Session(session, session.Id)));
    }

    internal async Task<AuthResult<Confirmation>> StopAsync(OperationContext client)
    {
        var session = await db.Sessions.SingleOrDefaultAsync(s => s.PlatformSessionHash == client.Administrator!.TokenHash,
            client.Cancellation);
        if (session == null) return new(404, null);
        client.Audit.UserId = session.UserId;
        client.Audit.ResourceId = session.Id;
        return await db.Sessions.Where(s => s.Id == session.Id && s.PlatformSessionHash == client.Administrator!.TokenHash)
            .ExecuteDeleteAsync(client.Cancellation) == 1 ? new(200, new Confirmation()) : new(404, null);
    }
}
