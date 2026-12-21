using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;

namespace Auth.AspNetCore;

// Pin the choice across ASP.NET authentication and subsequent service dispatches.
// Each new operation still validates the selected session against current SQL state.
internal sealed class SessionCredentials
{
    private readonly object gate = new();
    private Task<Selection>? selected;
    private sealed class Selection(Guid tenant, string? token, bool conflict = false)
    {
        internal Guid Tenant => tenant;
        internal string? Token => token;
        internal bool Conflict => conflict;
    }

    internal async Task<AuthFailure?> NormalizeAsync(OperationContext client, SessionBearer bearer,
        Tenant tenant, SessionReader reader)
    {
        if (!bearer.Enabled(tenant.Slug)) return null;
        client.Bearer = bearer;
        Task<Selection> choice;
        lock (gate)
        {
            if (selected == null)
            {
                var cookie = bearer.Decode(client.IncomingCookie(bearer.CookieName));
                if (client.Authorization is not { } header)
                {
                    selected = Task.FromResult(new Selection(tenant.Id, cookie));
                }
                else
                {
                    if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) || header.Contains(','))
                        return null;
                    var value = header["Bearer ".Length..].Trim();
                    // Compact application tokens belong only to the JWT codec, including on failure.
                    if (value.Count(c => c == '.') >= 2) return null;
                    selected = SelectAsync(tenant.Id, reader, cookie, bearer.Decode(value),
                        bearer.AllowCookieFallback, client.Cancellation);
                }
            }
            choice = selected;
        }
        var result = await choice;
        if (result.Tenant != tenant.Id) return new(401);
        if (result.Conflict) return new(400, "CONFLICTING_SESSION_CREDENTIALS");
        client.SessionToken = result.Token;
        client.Authorization = null;
        return null;
    }

    private static async Task<Selection> SelectAsync(Guid tenant, SessionReader reader, string? cookie,
        string? token, bool fallback, CancellationToken ct)
    {
        if (token == null) return new(tenant, fallback ? cookie : null);
        if (cookie == null || cookie == token) return new(tenant, token);
        var cookieHash = OpaqueToken.Hash(cookie);
        var bearerHash = OpaqueToken.Hash(token);
        var live = await reader.Active().Where(s => s.PlatformSessionHash == null &&
            (s.TokenHash == cookieHash || s.TokenHash == bearerHash)).Select(s => s.TokenHash).ToListAsync(ct);
        if (live.Contains(cookieHash) && live.Contains(bearerHash)) return new(tenant, null, true);
        return new(tenant, fallback && live.Contains(cookieHash) ? cookie : token);
    }
}
