using Auth.Core.Users;
using Auth.AspNetCore;
using Auth.Permissions;

internal static class WorkspaceEndpoints
{
    public static void MapWorkspace(this WebApplication app)
    {
        MapReads(app.MapGroup("/api/workspace"));
        MapReads(app.MapGroup("/api/platform/tenants/{slug}/workspace").WithMetadata(new AllowImpersonation()));
    }

    private static void MapReads(RouteGroupBuilder group)
    {
        group.MapGet("/access", GetAccessAsync).RequireAuthorization();
        group.MapGet("/reports", () => Results.Ok(new[] { "Project activity" }))
            .RequirePermission("Reports", PermissionAction.View);
        group.MapGet("/billing", () => Results.Ok(new { plan = "Studio" }))
            .RequirePermission("Billing", PermissionAction.View);
    }

    private static async Task<IResult> GetAccessAsync(HttpContext http, PermissionEvaluator evaluator)
    {
        var user = http.Features.Get<TenantUser>();
        if (user == null)
            return Results.Unauthorized();

        var access = new Dictionary<string, List<string>>();
        foreach (var service in new[] { "Projects", "Reports", "Billing" })
        {
            var actions = new List<string>();
            foreach (var action in Enum.GetValues<PermissionAction>())
            {
                if (await evaluator.AllowsAsync(user, service, action, cancellationToken: http.RequestAborted))
                    actions.Add(action.ToString());
            }
            access[service] = actions;
        }
        return Results.Ok(access);
    }
}
