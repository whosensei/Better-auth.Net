using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Auth.AspNetCore;

internal static class SocialRoutes
{
    internal static void Map(RouteGroupBuilder tenantRoutes)
    {
        var group = tenantRoutes.MapGroup("/social").WithMetadata(new ServiceOperation());
        group.MapGet("/accounts", (ILinkedAccounts service, HttpContext http) =>
            service.ListAsync(http.RequestAborted).ToHttp(http));
        group.MapPost("/account-info", (ILinkedAccounts service, ProviderTokenRequest input, HttpContext http) =>
            service.GetInfoAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/tokens/access", (IProviderTokenService service, ProviderTokenRequest input, HttpContext http) =>
            service.GetAccessTokenAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/tokens/refresh", (IProviderTokenService service, ProviderTokenRequest input, HttpContext http) =>
            service.RefreshAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/unlink", (ILinkedAccounts service, UnlinkRequest input, HttpContext http) =>
            service.UnlinkAsync(input, http.RequestAborted).ToHttp(http));
        group.MapGet("/providers", (ISocialLoginService service, HttpContext http) =>
            service.ListProvidersAsync(http.RequestAborted).ToHttp(http));
        group.MapPost("/start", (ISocialLoginService service, StartSocialLogin input, HttpContext http) =>
            service.StartAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/logout-url", (ISocialLoginService service, ProviderTokenRequest input, HttpContext http) =>
            service.GetLogoutUrlAsync(input.ProviderId ?? "", http.RequestAborted).ToHttp(http));
        group.MapPost("/complete", (ISocialLoginService service, SocialCallback input, HttpContext http) =>
            service.CompleteAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/confirm-email", (ISocialLoginService service, ConfirmEmailRequest input, HttpContext http) =>
            service.ConfirmEmailAsync(input, http.RequestAborted).ToHttp(http));
    }
}
