using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class PlatformSignOutHandler(
    AuthDb db, TimeProvider clock)
{
    internal async Task<AuthResult<Confirmation>> HandleAsync(OperationContext client)
    {
        if (client.TryRead(PlatformSessions.Cookie, out var token))
        {
            client.Administrator = await PlatformSessions.ReadAsync(db, client, clock);
            var hash = OpaqueToken.Hash(token);
            await db.PlatformSessions.Where(s => s.TokenHash == hash).ExecuteDeleteAsync(client.Cancellation);
        }
        client.Clear(PlatformSessions.Cookie);
        return new(200, new Confirmation());
    }
}
