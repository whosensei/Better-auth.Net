using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Auth.AspNetCore;

using System.Net.Http.Headers;
using System.Text.Json;

internal static class ScimRoutes
{
    private const string Media = "application/scim+json";
    internal static void Map(RouteGroupBuilder routes) =>
        routes.MapMethods("/scim/v2/{resource}/{id?}", ["GET", "POST", "PUT", "PATCH", "DELETE"], Execute);

    private static async Task<IResult> Execute(HttpContext http, string resource, string? id, IScimService service)
    {
        var request = http.Request;
        var ct = http.RequestAborted;
        JsonElement? body = null;
        if (request.Method is "POST" or "PUT" or "PATCH")
        {
            if (!request.HasJsonContentType()) return Error(415);
            if (request.ContentLength is null or > 1048576) return Error(413);
            try { body = await request.ReadFromJsonAsync<JsonElement>(ct); }
            catch (JsonException) { return Error(400, "invalidSyntax"); }
        }
        var bearer = AuthenticationHeaderValue.TryParse(request.Headers.Authorization, out var header) &&
            header.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) ? header.Parameter : null;
        var query = request.Query;
        if (!int.TryParse(query["startIndex"].FirstOrDefault() ?? "1", out var start) ||
            !int.TryParse(query["count"].FirstOrDefault() ?? "100", out var count)) return Error(400);
        var result = await service.ExecuteAsync(new(bearer ?? "", resource, request.Method, id, body,
            query["filter"].FirstOrDefault(), start, count, request.Headers.IfMatch.FirstOrDefault(),
            query["attributes"].FirstOrDefault(), query["excludedAttributes"].FirstOrDefault()), ct);
        if (result.StatusCode == 401) http.Response.Headers.WWWAuthenticate = "Bearer";
        if (!result.IsSuccess) return Error(result.StatusCode, result.StatusCode == 409 ? "uniqueness" : result.ErrorCode);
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
