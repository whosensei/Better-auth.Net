using Auth.Core;
using Auth.SqlServer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Auth.AspNetCore;

/// <summary>Registers and maps authentication services.</summary>
public static partial class Endpoints
{
    /// <summary>Registers the authentication store and parent domain.</summary>
    public static IServiceCollection AddAuth(this IServiceCollection services, string connection, string domain)
    {
        if (Uri.CheckHostName(domain) != UriHostNameType.Dns)
            throw new ArgumentException("Expected a DNS name.", nameof(domain));
        services.AddAuthOperations();
        services.AddOptions<ExternalUserOptions>();
        services.AddOptions<CredentialOptions>();
        services.AddOptions<TenantSessionOptions>().Validate(o =>
            o.LastSeenInterval >= TimeSpan.FromMinutes(1) && o.LastSeenInterval <= TimeSpan.FromDays(1),
            "LastSeenInterval must be between one minute and one day.");
        services.AddScoped<TenantSessionPolicy>();
        services.AddScoped<InvitationRegistry>();
        services.AddScoped<InvitationDelivery>();
        services.AddScoped<SessionIssuer>();
        services.AddScoped<TokenIssuer>();
        services.AddScoped<SessionReader>();
        services.AddScoped<SessionSlider>();
        services.AddScoped<CredentialChanges>();
        services.AddScoped<AccountConfirmation>();
        services.AddScoped<TenantCredentialPolicy>();
        services.AddScoped<CredentialService>();
        services.AddScoped<AuthProtection>();
        services.AddScoped<Auth.Core.Security.ISecurityStore>(sp => sp.GetRequiredService<AuthDb>());
        services.TryAddScoped<Auth.Core.Security.ISecurityCounterStore>(sp =>
            sp.GetRequiredService<Auth.Core.Security.ISecurityStore>());
        services.AddScoped<IGuestSessionStore, GuestSessionStore>();
        services.AddSingleton(new Domain(domain));
        services.TryAddSingleton(TimeProvider.System);
        services.AddScoped<IPasswordHasher<PlatformAdmin>, PasswordHasher<PlatformAdmin>>();
        services.AddScoped<IPasswordHasher<User>, PasswordHasher<User>>();
        return services.AddDbContext<AuthDb>(options => options.UseSqlServer(connection,
            sql => sql.MigrationsHistoryTable("__EFMigrationsHistory", "auth")));
    }

    /// <summary>Maps email and session endpoints under /api/auth.</summary>
    public static RouteGroupBuilder MapAuth(this IEndpointRouteBuilder routes)
    {
        var group = routes.MapGroup("/api/auth");
        var domain = routes.ServiceProvider.GetRequiredService<Domain>().Value;
        group.AddEndpointFilter(async (ctx, next) =>
        {
            var http = ctx.HttpContext;
            if (http.GetEndpoint()?.Metadata.GetMetadata<ServiceOperation>() != null)
                return await next(ctx);
            var request = http.Request;
            if (!RequestGuard.IsSameOriginHttps(http))
                return Results.StatusCode(403);

            var slug = TenantHost.Resolve(request.Host.Host, domain);
            var db = http.RequestServices.GetRequiredService<AuthDb>();
            if (slug == null || !await db.BindAsync(slug, http.RequestAborted))
                return Results.NotFound();
            return await WebClient.FilterAsync(ctx, next);
        });

        group.MapGet("/options", (AuthDb db) => new
        {
            db.Current!.Slug, db.Current.AllowPassword, db.Current.AllowRegistration,
            allowInvitations = db.Current.AllowRegistration || db.Current.InvitationOnly
        });
        var operations = group.MapGroup("").WithMetadata(new ServiceOperation());
        operations.MapOperations(routes.ServiceProvider);
        operations.MapCredentials(routes.ServiceProvider);
        var registered = routes.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
        if (registered.IsService(typeof(ITwoFactorService))) TwoFactorRoutes.Map(group);
        if (registered.IsService(typeof(ISocialLoginService))) SocialRoutes.Map(group);
        if (registered.IsService(typeof(IPhoneNumberService))) PhoneRoutes.Map(operations);
        if (registered.IsService(typeof(IPasswordlessService))) PasswordlessRoutes.Map(operations);
        if (registered.IsService(typeof(IApiKeyService))) ApiKeyRoutes.Map(operations);
        if (registered.IsService(typeof(IEnterpriseService))) EnterpriseRoutes.Map(operations);
        if (registered.IsService(typeof(IScimService))) ScimRoutes.Map(operations);
        return group;
    }
}

internal sealed class ServiceOperation;
