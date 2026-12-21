using Auth.GuestAccess;
using Auth.Permissions;
using Auth.Security;
using Auth.Permissions.Groups;
using Auth.AspNetCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuth(
    builder.Configuration.GetConnectionString("Auth") ?? throw new InvalidOperationException("Set ConnectionStrings__Auth."),
    builder.Configuration["Auth:Domain"] ?? throw new InvalidOperationException("Set Auth__Domain."));
builder.Services.AddAuthSecurity(options =>
    options.UseConfiguration(builder.Configuration.GetSection("Security")));
builder.Services.AddAuthentication("Auth").AddAuthSession();
builder.Services.AddAuthGuestAccess();
builder.Services.AddControllers();
builder.Services.AddPermissions();
builder.Services.Configure<GroupPermissionOptions>(builder.Configuration.GetSection("Permissions"));
var app = builder.Build();
if (args is ["bootstrap-admin" or "reset-admin-password"])
{
    using var scope = app.Services.CreateScope();
    var email = builder.Configuration["Bootstrap:Email"] ?? "";
    var passwordInput = builder.Configuration["Bootstrap:Password"] ?? "";
    if (args[0] == "bootstrap-admin")
        await scope.ServiceProvider.CreatePlatformAdminAsync(email, passwordInput);
    else
        await scope.ServiceProvider.ResetPlatformPasswordAsync(email, passwordInput);
    return;
}
app.UseAuthentication();
app.UseAuthorization();
app.MapAuth();
app.MapGuestAccess();
app.MapControllers();
app.MapGet("/public/countries", () => Results.Ok(new[] { "Canada", "India" })).AllowGuest();
app.MapPost("/public/applications", () => Results.NoContent()).AllowGuest();
app.MapAuthPlatform();
app.MapGet("/account", (System.Security.Claims.ClaimsPrincipal user) =>
    Results.Ok(new { user.Identity!.Name })).RequireAuthorization();
app.MapGet("/api/platform/tenants/{slug}/support", (System.Security.Claims.ClaimsPrincipal user) =>
    Results.Ok(new { user.Identity!.Name, actor = user.FindFirst("impersonated_by")?.Value }))
    .WithMetadata(new AllowImpersonation()).RequireAuthorization();
app.MapSupplierReports();
app.Run();

/// <summary>Entry point for the sample host and its HTTP tests.</summary>
public partial class Program;
