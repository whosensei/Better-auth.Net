using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class SignOutHandler(
    AuthDb db,
    SessionReader reader, MultiSession? device = null)
{
    internal async Task<AuthResult<Confirmation>> HandleAsync(OperationContext client)
    {
        var session = await reader.CurrentAsync(client);
        if (device != null && !client.HasAuthorization)
            await device.SignOutAsync(client, session);
        else if (session != null)
            await db.Sessions.Where(s => s.Id == session.Id).ExecuteDeleteAsync(client.Cancellation);
        if (client.Authorization == null)
            SessionCookie.Clear(client);
        return new(200, new Confirmation());
    }
}
