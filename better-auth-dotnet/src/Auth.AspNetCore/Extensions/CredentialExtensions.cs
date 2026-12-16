using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.AspNetCore;

/// <summary>Registers email-dependent account operations with the application's delivery provider.</summary>
public static class CredentialExtensions
{
    /// <summary>Enable email confirmation, address changes and password recovery.</summary>
    public static IServiceCollection AddCredentialEmails<TSender>(this IServiceCollection services,
        Action<CredentialOptions>? configure = null) where TSender : class, ICredentialEmailSender
    {
        if (configure != null)
            services.Configure(configure);
        services.AddScoped<ICredentialEmailSender, TSender>();
        services.AddScoped<CredentialTokenIssuer>();
        return services;
    }

    internal static void MapCredentials(this RouteGroupBuilder group, IServiceProvider services)
    {
        if (!services.GetRequiredService<IServiceProviderIsService>().IsService(typeof(CredentialTokenIssuer)))
            return;
        group.MapPost("/request-password-reset", (ICredentialManagement service, HttpContext http, EmailRequest input) =>
            service.RequestPasswordResetAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/reset-password", (ICredentialManagement service, HttpContext http, ResetPasswordRequest input) =>
            service.ResetPasswordAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/change-email", (ICredentialManagement service, HttpContext http, ChangeEmailRequest input) =>
            service.ChangeEmailAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/confirm-email-change", (ICredentialManagement service, HttpContext http, ConfirmEmailRequest input) =>
            service.ConfirmEmailChangeAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/send-verification-email", (ICredentialManagement service, HttpContext http, EmailRequest input) =>
            service.SendVerificationEmailAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/verify-email", (ICredentialManagement service, HttpContext http, ConfirmEmailRequest input) =>
            service.VerifyEmailAsync(input, http.RequestAborted).ToHttp(http));
    }
}
