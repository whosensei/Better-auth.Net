using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal static class PlatformSessions
{
    internal const string Cookie = "__Host-better-auth.platform";

    internal static async Task<PlatformSession?> ReadAsync(AuthDb db, OperationContext client, TimeProvider clock)
    {
        if (!client.TryRead(Cookie, out var token))
            return null;
        var hash = OpaqueToken.Hash(token);
        var now = clock.GetUtcNow();
        return await db.PlatformSessions.AsNoTracking().SingleOrDefaultAsync(
            s => s.TokenHash == hash && s.ExpiresAt > now, client.Cancellation);
    }
}
