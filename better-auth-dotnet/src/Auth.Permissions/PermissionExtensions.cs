using Auth.Permissions.Groups;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Auth.Permissions;

/// <summary>Opt-in authorization for endpoints protected by the Auth session scheme.</summary>
public static class PermissionExtensions
{
    /// <summary>Use reloadable group configuration for standalone installations.</summary>
    public static IServiceCollection AddPermissions(this IServiceCollection services)
    {
        services.AddOptions<GroupPermissionOptions>();
        return services.AddPermissions<GroupPermissionProvider>();
    }

    /// <summary>Use the host application's scoped permission provider.</summary>
    public static IServiceCollection AddPermissions<TProvider>(this IServiceCollection services)
        where TProvider : class, IPermissionProvider
    {
        services.AddAuthorization();
        services.AddScoped<IPermissionProvider, TProvider>();
        services.TryAddScoped<PermissionEvaluator>();
        services.TryAddEnumerable(ServiceDescriptor.Scoped<IAuthorizationHandler, PermissionHandler>());
        return services;
    }

    /// <summary>Require a service action and optionally resolve ownership from an authoritative resource.</summary>
    public static RouteHandlerBuilder RequirePermission(this RouteHandlerBuilder endpoint, string service,
        PermissionAction action, Func<HttpContext, ValueTask<ResourceScope?>>? resolveResource = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(service);
        return endpoint.RequireAuthorization(policy => policy.AddAuthenticationSchemes("Auth")
            .RequireAuthenticatedUser().AddRequirements(new PermissionRequirement(service, action, resolveResource)));
    }
}
