using Auth.Abstractions.Plugins;
using Auth.Core.Credentials;
using Auth.Core.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Auth.GuestAccess;

internal sealed class GuestRequest(IGuestSessionStore store, ISecurityCounterStore counters, TimeProvider clock,
    IOptions<GuestAccessOptions> settings, ILogger<GuestRequest> logger)
{
    private const string Cookie = "__Host-better-auth.guest";
    private readonly GuestAccessOptions options = settings.Value;

    private static string? Fingerprint(HttpRequest request) =>
        request.Cookies[Cookie] is { Length: OpaqueToken.Length } value ? OpaqueToken.Hash(value) : null;

    private static bool Trusted(HttpContext http, bool write)
    {
        http.Response.Headers.CacheControl = "no-store";
        var request = http.Request;
        if (!request.IsHttps) return false;
        if (request.Headers.TryGetValue("Origin", out var origin) &&
            !string.Equals(origin.ToString(), "https://" + request.Host, StringComparison.OrdinalIgnoreCase))
            return false;
        return !write || (origin.Count == 1 && request.Headers["X-Guest-Access"] == "1");
    }

    private async Task<int> ReserveAsync(HttpContext http, string operation, int limit, int minutes)
    {
        var key = OpaqueToken.Hash($"guest:{operation}:{http.Connection.RemoteIpAddress}");
        var now = clock.GetUtcNow();
        CounterLease lease;
        try
        {
            lease = await counters.ReserveAsync(key, limit, now, TimeSpan.FromMinutes(minutes),
                TimeSpan.Zero, http.RequestAborted);
        }
        catch (CounterUnavailableException)
        {
            return StatusCodes.Status503ServiceUnavailable;
        }
        if (lease.RetryAfter > 0)
            http.Response.Headers.RetryAfter = lease.RetryAfter.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return lease.RetryAfter > 0 ? StatusCodes.Status429TooManyRequests : 0;
    }

    internal async Task<IResult> StartAsync(HttpContext http)
    {
        if (!Trusted(http, true)) return Results.StatusCode(403);
        var ct = http.RequestAborted;
        if (await store.BindAsync(http.Request.Host.Host, ct) is not Guid tenant) return Results.NotFound();
        var denial = await ReserveAsync(http, "start", options.StartLimit, 10);
        if (denial != 0) return Results.StatusCode(denial);
        await counters.PurgeCountersAsync(clock.GetUtcNow(), ct);
        if (Fingerprint(http.Request) is { } previous) await store.RevokeAsync(previous, ct);
        var token = OpaqueToken.Generate();
        await store.CreateAsync(OpaqueToken.Hash(token), clock.GetUtcNow() + options.Lifetime, ct);
        http.Response.Cookies.Append(Cookie, token, new CookieOptions
        {
            Path = "/", Secure = true, HttpOnly = true, SameSite = SameSiteMode.Strict, MaxAge = options.Lifetime
        });
        logger.LogInformation("Guest session issued for tenant {TenantId}", tenant);
        return Results.NoContent();
    }

    internal async Task<IResult> EndAsync(HttpContext http)
    {
        if (!Trusted(http, true)) return Results.StatusCode(403);
        if (await store.BindAsync(http.Request.Host.Host, http.RequestAborted) is not Guid tenant)
            return Results.NotFound();
        var denial = await ReserveAsync(http, "end", options.StartLimit, 10);
        if (denial != 0) return Results.StatusCode(denial);
        if (Fingerprint(http.Request) is { } hash) await store.RevokeAsync(hash, http.RequestAborted);
        http.Response.Cookies.Delete(Cookie, new CookieOptions { Path = "/", Secure = true, HttpOnly = true });
        logger.LogInformation("Guest session ended for tenant {TenantId}", tenant);
        return Results.NoContent();
    }

    internal async Task<Guid?> ValidateAsync(HttpContext http, bool write)
    {
        if (Fingerprint(http.Request) is not { } hash || !Trusted(http, write)) return null;
        var ct = http.RequestAborted;
        if (await store.BindAsync(http.Request.Host.Host, ct) is not Guid tenant) return null;
        if (await ReserveAsync(http, write ? "submit" : "read", write ? options.SubmitLimit : options.ReadLimit, 1) > 0)
            return null;
        return await store.ExistsAsync(hash, ct) ? tenant : null;
    }
}
