using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.AspNetCore;

public static partial class Endpoints
{
    /// <summary>Maps platform operations exclusively on the reserved admin subdomain.</summary>
    public static RouteGroupBuilder MapAuthPlatform(this IEndpointRouteBuilder routes)
    {
        var group = routes.MapGroup("/api/platform");
        var domain = routes.ServiceProvider.GetRequiredService<Domain>().Value;
        group.AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            if (http.GetEndpoint()?.Metadata.GetMetadata<ServiceOperation>() != null)
                return await next(context);
            if (!string.Equals(http.Request.Host.Host, "admin." + domain, StringComparison.OrdinalIgnoreCase))
                return Results.NotFound();
            if (!RequestGuard.IsSameOriginHttps(http)) return Results.StatusCode(403);
            return await WebClient.FilterAsync(context, next);
        });
        group.MapGroup("").WithMetadata(new ServiceOperation()).MapAdministration();
        return group;
    }
}
