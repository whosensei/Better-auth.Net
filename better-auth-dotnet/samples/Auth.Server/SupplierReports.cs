using Auth.Core.Users;
using Auth.Permissions;

internal static class SupplierReports
{
    // The route identifies the whole supplier collection within the current tenant.
    public static void MapSupplierReports(this WebApplication app)
    {
        app.MapGet("/suppliers/{supplierId}/reports", (string supplierId) => Results.Ok(new { supplierId }))
            .RequirePermission("Reports", PermissionAction.View, http =>
            {
                var user = http.Features.Get<TenantUser>()!;
                var supplier = http.Request.RouteValues["supplierId"]?.ToString();
                return ValueTask.FromResult<ResourceScope?>(new ResourceScope(user.TenantId, "supplier", supplier));
            });
    }
}
