using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Auth.AspNetCore;

using System.Net.Http.Headers;
using System.Text.Json;

internal static class ScimRoutes
{
    private const string Media = "application/scim+json";
    internal static void Map(RouteGroupBuilder routes)
    {
        routes.MapMethods("/scim/v2/{resource}/{id?}", ["GET", "POST", "PUT", "PATCH", "DELETE"], Execute);
        var catalog = routes.MapGroup("/scim/connections");
        catalog.AddEndpointFilter(async (context, next) =>
        {
            context.HttpContext.Response.Headers.CacheControl = "no-store";
            return await next(context);
        });
        catalog.MapPost("", (ScimConnectionCreate input, IScimConnections service, HttpContext http) =>
            service.CreateAsync(input, http.RequestAborted).ToHttp(http));
        catalog.MapGet("", (IScimConnections service, HttpContext http) =>
            service.ListAsync(http.RequestAborted).ToHttp(http));
        catalog.MapGet("/{id}", (string id, IScimConnections service, HttpContext http) =>
            service.GetAsync(id, http.RequestAborted).ToHttp(http));
        catalog.MapPatch("/{id}", (string id, ScimConnectionUpdate input, IScimConnections service, HttpContext http) =>
            service.UpdateAsync(id, input, http.RequestAborted).ToHttp(http));
        catalog.MapPost("/{id}/rotate", (string id, ScimRotation input, IScimConnections service, HttpContext http) =>
            service.RotateAsync(id, input, http.RequestAborted).ToHttp(http));
        catalog.MapPost("/{id}/revoke/{credential:guid}", (string id, Guid credential, IScimConnections service, HttpContext http) =>
            service.RevokeAsync(id, credential, http.RequestAborted).ToHttp(http));
        catalog.MapDelete("/{id}", (string id, IScimConnections service, HttpContext http) =>
            service.DecommissionAsync(id, http.RequestAborted).ToHttp(http));
        catalog.MapGet("/{id}/events", (string id, long? after, IScimConnections service, HttpContext http) =>
            service.EventsAsync(id, after ?? 0, http.RequestAborted).ToHttp(http));
    }

    private static async Task<IResult> Execute(HttpContext http, string resource, string? id, IScimService service)
    {
        var request = http.Request;
        var ct = http.RequestAborted;
        async Task<AuthResult<JsonElement?>> ReadDocument(int limit, CancellationToken cancellation)
        {
            if (!request.HasJsonContentType()) return new(415, null);
            if (request.ContentLength > limit) return new(413, null);
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            while (true)
            {
                var size = (int)Math.Min(chunk.Length, limit - buffer.Length + 1);
                var read = await request.Body.ReadAsync(chunk.AsMemory(0, size), cancellation);
                if (read == 0) break;
                if (buffer.Length + read > limit) return new(413, null);
                buffer.Write(chunk, 0, read);
            }
            try { return new(200, JsonSerializer.Deserialize<JsonElement>(buffer.GetBuffer().AsSpan(0, (int)buffer.Length))); }
            catch (JsonException) { return new(400, null, "invalidSyntax"); }
        }
        var bearer = AuthenticationHeaderValue.TryParse(request.Headers.Authorization, out var header) &&
            header.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) ? header.Parameter : null;
        var query = request.Query;
        if (!int.TryParse(query["startIndex"].FirstOrDefault() ?? "1", out var start) ||
            !int.TryParse(query["count"].FirstOrDefault() ?? "100", out var count)) return Error(400);
        var result = await service.ExecuteAsync(new(bearer ?? "", resource, request.Method, id, null,
            query["filter"].FirstOrDefault(), start, count, request.Headers.IfMatch.FirstOrDefault(),
            query["attributes"].FirstOrDefault(), query["excludedAttributes"].FirstOrDefault()) { ReadDocument = ReadDocument }, ct);
        if (result.StatusCode == 401) http.Response.Headers.WWWAuthenticate = "Bearer realm=\"SCIM\"";
        if (!result.IsSuccess) return Error(result.StatusCode, result.ErrorCode ?? (result.StatusCode == 409 ? "uniqueness" : null));
        if (result.Value is not { } value) return Results.NoContent();
        if (value.TryGetProperty("meta", out var meta) && meta.TryGetProperty("version", out var version))
            http.Response.Headers.ETag = version.GetString();
        if (result.StatusCode == 201) http.Response.Headers.Location = request.PathBase + request.Path + "/" + value.GetProperty("id").GetString();
        return Results.Json(value, contentType: Media, statusCode: result.StatusCode);
    }

    private static IResult Error(int status, string? type = null) => Results.Json(new
    {
        schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:Error" }, status = status.ToString(), scimType = type
    }, contentType: Media, statusCode: status);
}
