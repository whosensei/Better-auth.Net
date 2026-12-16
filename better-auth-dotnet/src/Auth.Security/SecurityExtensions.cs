using Auth.Core.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Auth.Security;

/// <summary>Defense for the library's authentication and administration endpoints.</summary>
public static class SecurityExtensions
{
    /// <summary>HTTP client for the optional Pwned Passwords prefix lookup.</summary>
    public const string PasswordClient = "Auth.Security.PwnedPasswords";

    /// <summary>Register SQL-backed throttling, password lockouts and new-password screening.</summary>
    public static IServiceCollection AddAuthSecurity(this IServiceCollection services,
        Action<SecurityOptions>? configure = null)
    {
        services.AddOptions<SecurityOptions>();
        if (configure != null) services.Configure(configure);
        services.AddHttpClient(PasswordClient, client =>
        {
            client.BaseAddress = new Uri("https://api.pwnedpasswords.com/range/");
            client.Timeout = TimeSpan.FromSeconds(4);
            client.MaxResponseContentBufferSize = 512 * 1024;
            client.DefaultRequestHeaders.Add("Add-Padding", "true");
            client.DefaultRequestHeaders.UserAgent.ParseAdd("Auth.Security/1.0");
        }).RemoveAllLoggers().ConfigurePrimaryHttpMessageHandler(() =>
            new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
        services.TryAddScoped<CurrentPolicy>();
        services.TryAddScoped<RequestLimiter>();
        services.TryAddScoped<PasswordAttempts>();
        services.TryAddScoped<PasswordScreen>();
        services.TryAddScoped<ISecurityGuard, SecurityGuard>();
        return services;
    }
}
