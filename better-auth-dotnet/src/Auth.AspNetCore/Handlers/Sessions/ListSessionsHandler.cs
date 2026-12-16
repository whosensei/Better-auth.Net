using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class ListSessionsHandler(
    SessionReader reader)
{
    internal async Task<AuthResult<IReadOnlyList<SessionResponse>>> HandleAsync(OperationContext client)
    {
        var current = await reader.CurrentAsync(client);
        if (current == null)
            return new(401, null);

        var sessions = await reader.Active().Where(s => s.UserId == current.UserId)
            .OrderByDescending(s => s.Id == current.Id).ThenByDescending(s => s.LastSeenAt)
            .Select(s => ProfileMapping.Session(s, current.Id)).ToListAsync(client.Cancellation);
        return new(200, sessions);
    }
}
