using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class AdminSessionsHandler(AuthDb db, SessionReader sessions)
{
    internal async Task<AuthResult<IReadOnlyList<SessionResponse>>> ListAsync(Guid id, CancellationToken ct)
    {
        if (!await db.Users.AnyAsync(u => u.Id == id, ct)) return new(404, null);
        return new(200, await sessions.Active().Where(s => s.UserId == id)
            .OrderByDescending(s => s.LastSeenAt).Select(s => ProfileMapping.Session(s, Guid.Empty)).ToArrayAsync(ct));
    }

    internal async Task<AuthResult<Confirmation>> RevokeAsync(Guid id, Guid sessionId, CancellationToken ct) =>
        await db.Sessions.Where(s => s.UserId == id && s.Id == sessionId).ExecuteDeleteAsync(ct) == 1
            ? new(200, new Confirmation()) : new(404, null);
}
