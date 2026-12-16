using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Auth.AspNetCore;

internal static class ApiKeyRoutes
{
    internal sealed record DeleteKey(Guid Id);

    internal static void Map(RouteGroupBuilder routes)
    {
        var keys = routes.MapGroup("/api-key");
        keys.MapPost("/create", (ApiKeyCreate input, IApiKeyService service, HttpContext http) =>
            service.CreateAsync(input, http.RequestAborted).ToHttp(http));
        keys.MapGet("/list", (Guid? organizationId, string? configId, IApiKeyService service, HttpContext http) =>
            service.ListAsync(organizationId, configId, http.RequestAborted).ToHttp(http));
        keys.MapGet("/get", (Guid id, IApiKeyService service, HttpContext http) => service.GetAsync(id, http.RequestAborted).ToHttp(http));
        keys.MapPost("/update", (ApiKeyUpdate input, IApiKeyService service, HttpContext http) =>
            service.UpdateAsync(input, http.RequestAborted).ToHttp(http));
        keys.MapPost("/delete", (DeleteKey input, IApiKeyService service, HttpContext http) =>
            service.DeleteAsync(input.Id, http.RequestAborted).ToHttp(http));
        keys.MapPost("/delete-all-expired-api-keys", (IApiKeyService service, HttpContext http) =>
            service.DeleteExpiredAsync(http.RequestAborted).ToHttp(http));
    }
}
