using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.AspNetCore;

internal static class JwtEndpoints
{
    internal static void MapJwt(this RouteGroupBuilder group, IServiceProvider services)
    {
        var options = services.GetService<JwtRoutes>();
        group.MapGet("/get-session", async (ISessionService sessions, HttpContext http) =>
        {
            var result = await sessions.GetSessionAsync(http.RequestAborted);
            if (options?.SetSessionHeader == true && result.Value != null)
            {
                var service = http.RequestServices.GetRequiredService<IJwtService>();
                var jwt = await service.GetTokenAsync(http.RequestAborted);
                if (jwt.Value != null)
                {
                    var headers = http.Response.Headers;
                    headers["set-auth-jwt"] = jwt.Value.Token;
                    if (!headers.GetCommaSeparatedValues("Access-Control-Expose-Headers")
                        .Contains("set-auth-jwt", StringComparer.OrdinalIgnoreCase))
                        headers.AppendCommaSeparatedValues("Access-Control-Expose-Headers", "set-auth-jwt");
                }
            }
            return result.ToHttp(http);
        });
        if (options == null) return;
        group.MapGet("/token", (IJwtService service, HttpContext http) =>
            service.GetTokenAsync(http.RequestAborted).ToHttp(http));
        group.MapGet(options.JwksPath, async (IJwtService service, HttpContext http) =>
        {
            var result = await service.GetJwksAsync(http.RequestAborted);
            if (result.IsSuccess) http.Response.Headers.CacheControl = "public, max-age=0, must-revalidate";
            return result.ToHttp(http);
        }).AllowAnonymous();
    }
}
