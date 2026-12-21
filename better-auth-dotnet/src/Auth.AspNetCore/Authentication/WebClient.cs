using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.AspNetCore;

internal static class WebClient
{
    internal static OperationContext Open(HttpContext http, string domain)
    {
        var request = http.Request;
        var credentials = http.Features.Get<SessionCredentials>();
        if (credentials == null) http.Features.Set(credentials = new SessionCredentials());
        return new(request.Host.Host, domain, http.Connection.RemoteIpAddress,
            key => request.Cookies[key], (key, value, expires, strict, age) =>
            {
                var options = new CookieOptions { Secure = true, Path = "/" };
                if (value == null) http.Response.Cookies.Delete(key, options);
                else
                {
                    options.HttpOnly = true;
                    options.SameSite = strict ? SameSiteMode.Strict : SameSiteMode.Lax;
                    options.Expires = expires;
                    options.MaxAge = age;
                    http.Response.Cookies.Append(key, value, options);
                }
            })
        {
            IsWeb = true,
            Credentials = credentials,
            PublishBearer = value =>
            {
                var headers = http.Response.Headers;
                if (value == null)
                {
                    headers.Remove(SessionBearer.Header);
                    return;
                }
                headers[SessionBearer.Header] = value;
                var exposed = headers.GetCommaSeparatedValues("Access-Control-Expose-Headers");
                if (!exposed.Contains(SessionBearer.Header, StringComparer.OrdinalIgnoreCase))
                    headers.AppendCommaSeparatedValues("Access-Control-Expose-Headers", SessionBearer.Header);
            },
            TrustedOrigin = RequestGuard.IsSameOriginHttps(http),
            CaptchaResponse = request.Headers["x-captcha-response"].ToString(),
            HasAuthorization = request.Headers.ContainsKey("Authorization"),
            Authorization = request.Headers.TryGetValue("Authorization", out var header) ? header.ToString() : null,
            UserAgent = request.Headers.UserAgent.ToString(),
            Cancellation = http.RequestAborted,
            Route = (http.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText ?? "unknown",
            Write = HttpMethods.IsPost(request.Method)
        };
    }

    internal static async ValueTask<object?> FilterAsync(EndpointFilterInvocationContext context,
        EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        var protection = http.RequestServices.GetRequiredService<AuthProtection>();
        var email = context.Arguments.OfType<EmailRequest>().FirstOrDefault()?.Email;
        var client = Open(http, http.RequestServices.GetRequiredService<Domain>().Value);
        var rejection = await http.RequestServices.GetRequiredService<SessionReader>().NormalizeAsync(client)
            ?? await protection.LimitAsync(client, email);
        if (rejection == null) return await next(context);
        return rejection.As<object>().ToHttp(http);
    }
}
