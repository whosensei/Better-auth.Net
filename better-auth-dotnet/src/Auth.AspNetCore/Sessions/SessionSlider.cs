using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Auth.AspNetCore;

internal sealed class SessionSlider(SessionReader reader, TenantSessionPolicy policy,
    TimeProvider clock, IHttpContextAccessor accessor, IOptionsSnapshot<TenantSessionOptions> options,
    MultiSession? device = null)
{
    // Never turn an application JWT into a cookie or overwrite a sign-in, switch or sign-out.
    internal async Task TryRenewAsync(OperationContext client)
    {
        if (client.Authorization != null || client.HasPendingChanges ||
            client.ValidatedSession is not { } session || SessionCookie.Read(client) is not { } token)
            return;
        var now = clock.GetUtcNow();
        if (policy.Current.Slide(session.CreatedAt, session.ExpiresAt, now) is not { } next)
            return;
        if (accessor.HttpContext is { } http)
        {
            var prefix = (client.Bearer?.CookieName ?? SessionCookie.Name) + "=";
            if (http.Response.HasStarted || !options.Value.ShouldRenew(http) ||
                http.Response.GetTypedHeaders().CacheControl?.Public == true ||
                http.Response.Headers.SetCookie.Any(v => v?.StartsWith(prefix, StringComparison.Ordinal) == true))
                return;
        }

        // Recheck eligibility in the conditional update. A concurrent winner owns the cookie write.
        var updated = await reader.Active().Where(s => s.Id == session.Id && s.TokenHash == session.TokenHash &&
                s.PlatformSessionHash == null && s.ExpiresAt == session.ExpiresAt)
            .ExecuteUpdateAsync(set => set.SetProperty(s => s.ExpiresAt, next), client.Cancellation);
        if (updated != 1) return;
        if (accessor.HttpContext is { } responseContext)
            responseContext.Response.Headers.CacheControl = "private, no-store";
        session.ExpiresAt = next;
        DateTimeOffset? expires = session.TransientCookie ? null : next;
        device?.RenewSlot(client, session, token, expires);
        SessionCookie.Write(client, token, expires);
    }
}
