using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

internal sealed class RefreshSessionHandler(
    SessionReader reader,
    TenantSessionPolicy policy,
    TimeProvider clock,
    AuthDb db, MultiSession? device = null)
{
    internal async Task<AuthResult<SessionRenewal>> HandleAsync(OperationContext client)
    {
        if ((client.Authorization != null) ||
            SessionCookie.Read(client) is not { } cookie)
            return new(401, null);

        var current = await reader.CurrentAsync(client);
        if (current == null)
            return new(401, null);

        var now = clock.GetUtcNow();
        var expires = policy.Current.Renew(current.CreatedAt, current.ExpiresAt, now);
        if (expires == null)
            return new(401, null);

        var updated = await db.Sessions.Where(s => s.Id == current.Id && s.ExpiresAt == current.ExpiresAt)
            .ExecuteUpdateAsync(set => set.SetProperty(s => s.ExpiresAt, expires.Value), client.Cancellation);
        if (updated == 0)
            return new(409, null);

        if (device != null)
            await device.RememberAsync(client, current, cookie, current.TransientCookie ? null : expires.Value);
        SessionCookie.Write(client, cookie, current.TransientCookie ? null : expires.Value);
        return new(200, new SessionRenewal(expires.Value));
    }
}
