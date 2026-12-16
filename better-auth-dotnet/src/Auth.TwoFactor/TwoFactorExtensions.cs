using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Auth.TwoFactor;

/// <summary>Opt-in multi-factor authentication for tenant identities.</summary>
public static class TwoFactorExtensions
{
    /// <summary>Registers authenticator enrollment, email challenges, recovery and trusted devices.</summary>
    public static IServiceCollection AddTwoFactor(this IServiceCollection services, Action<TwoFactorOptions>? configure = null)
    {
        services.AddScoped<SetupHandler>();
        services.AddScoped<FactorOwner>();
        services.AddScoped<TotpHandler>();
        services.AddScoped<TotpGenerator>();
        services.AddScoped<BackupCodeHandler>();
        services.AddScoped<RecoveryCodes>();
        services.AddScoped<ITwoFactorServerService, TwoFactorServerService>();
        services.AddScoped<SendOtpHandler>();
        services.AddScoped<VerifyChallengeHandler>();
        services.AddScoped<ForgetDevicesHandler>();
        services.AddScoped<ITwoFactorService, TwoFactorService>();
        services.AddOptions<TwoFactorOptions>();
        if (configure != null)
            services.Configure(configure);
        services.TryAddScoped<ITwoFactorGate, TwoFactorGate>();
        services.TryAddScoped<TenantFactorSettings>();
        services.TryAddScoped<FactorProtection>();
        services.TryAddScoped<TrustedDevice>();
        services.TryAddScoped<EmailChallenge>();
        services.TryAddScoped<ChallengeAccess>();
        services.TryAddScoped<ChallengeIssuer>();
        services.TryAddScoped<FactorVerifier>();
        services.TryAddScoped<ChallengeCompletion>();
        return services;
    }
}
