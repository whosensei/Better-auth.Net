using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Auth.Social;

/// <summary>Optional tenant-specific OpenID Connect sign-in.</summary>
public static class SocialExtensions
{
    /// <summary>Named backchannel for code exchange and provider signing keys.</summary>
    public const string HttpClientName = "Auth.Social";

    /// <summary>Register the shared social pipeline with tenant-specific OAuth clients.</summary>
    public static IServiceCollection AddGenericOAuth(this IServiceCollection services, Action<SocialOptions> configure) =>
        services.AddSocialLogin(configure);

    /// <summary>Register Google, Microsoft and configured OAuth clients together.</summary>
    public static IServiceCollection AddSocialLogin(this IServiceCollection services, Action<SocialOptions> configure)
    {
        services.Configure(configure);
        if (services.Any(d => d.ServiceType == typeof(TenantProviders))) return services;
        services.AddScoped<OAuthProtocol>();
        services.AddScoped<GrantProtection>();
        services.AddScoped<IProviderTokenService, ProviderTokenService>();
        services.AddScoped<ProviderTokenHandler>();
        services.AddScoped<ProviderProfileHandler>();
        services.AddScoped<ISocialLoginService, SocialLoginService>();
        services.AddScoped<SocialStartHandler>();
        services.AddScoped<SocialLogoutHandler>();
        services.AddScoped<ILinkedAccounts, LinkedAccounts>();
        services.AddScoped<LinkedAccountsHandler>();
        services.AddScoped<SocialCallbackHandler>();
        services.AddMemoryCache();
        services.AddHttpClient(HttpClientName, client =>
            {
                client.Timeout = TimeSpan.FromSeconds(10);
                client.MaxResponseContentBufferSize = 1024 * 1024;
            })
            .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
        services.AddScoped<ISignInPolicy>(sp => sp.GetRequiredService<TenantProviders>());
        services.TryAddScoped<TenantProviders>();
        services.TryAddScoped<SocialFlow>();
        services.TryAddScoped<IdentityToken>();
        services.TryAddScoped<CodeExchange>();
        services.TryAddScoped<SocialAccounts>();
        services.TryAddScoped<MailboxConfirmation>();
        return services;
    }
}
