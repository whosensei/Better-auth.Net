using Microsoft.AspNetCore.Http;

namespace Auth.AspNetCore;

internal static class RequestGuard
{
    internal static bool IsSameOriginHttps(HttpContext http)
    {
        var request = http.Request;
        http.Response.Headers.CacheControl = "no-store";
        return request.IsHttps && (!request.Headers.TryGetValue("Origin", out var origin) ||
            string.Equals(origin.ToString(), "https://" + request.Host, StringComparison.OrdinalIgnoreCase));
    }
}
