using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.GuestAccess;

/// <summary>Opt-in guest authentication for selected tenant endpoints.</summary>
public static class GuestAccessExtensions
{
    internal const string Scheme = "Auth.Guest";

    /// <summary>Register beside AddAuthSession. Does not change the default user scheme.</summary>
    public static IServiceCollection AddAuthGuestAccess(this IServiceCollection services,
        Action<GuestAccessOptions>? configure = null)
    {
        var options = services.AddOptions<GuestAccessOptions>();
        if (configure != null) options.Configure(configure);
        options.Validate(o => o.Lifetime >= TimeSpan.FromSeconds(1) && o.Lifetime <= TimeSpan.FromDays(1)
            && o.StartLimit > 0 && o.ReadLimit > 0 && o.SubmitLimit > 0, "Invalid guest limits.").ValidateOnStart();
        services.AddScoped<GuestRequest>();
        services.AddAuthentication().AddScheme<AuthenticationSchemeOptions, GuestAuthentication>(Scheme, null);
        services.AddAuthorizationBuilder().AddPolicy(Scheme, policy =>
            policy.AddAuthenticationSchemes("Auth", Scheme).RequireAuthenticatedUser());
        return services;
    }

    /// <summary>Map same-origin POST start and end routes. Both require X-Guest-Access: 1.</summary>
    public static RouteGroupBuilder MapGuestAccess(this IEndpointRouteBuilder routes)
    {
        var group = routes.MapGroup("/api/auth/guest").AllowAnonymous();
        group.MapPost("/start", (HttpContext http, GuestRequest guest) => guest.StartAsync(http));
        group.MapPost("/end", (HttpContext http, GuestRequest guest) => guest.EndAsync(http));
        return group;
    }

    /// <summary>Allow guests to call this endpoint.</summary>
    public static RouteHandlerBuilder AllowGuest(this RouteHandlerBuilder route) =>
        route.RequireAuthorization(new AllowGuestAttribute());
}
