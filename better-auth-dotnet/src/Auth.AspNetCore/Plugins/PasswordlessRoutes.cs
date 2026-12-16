using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Auth.AspNetCore;

internal static class PasswordlessRoutes
{
    internal static void Map(RouteGroupBuilder routes)
    {
        routes.MapPost("/sign-in/magic-link", (EmailRequest input, IPasswordlessService service, HttpContext http) =>
            service.SendAsync(new(input.Email!, "magic-link"), http.RequestAborted).ToHttp(http));
        routes.MapPost("/magic-link/verify", (EmailRedemption input, IPasswordlessService service, HttpContext http) =>
            service.SignInAsync(input, true, http.RequestAborted).ToHttp(http));
        routes.MapPost("/sign-in/email-otp", (EmailRedemption input, IPasswordlessService service, HttpContext http) =>
            service.SignInAsync(input, false, http.RequestAborted).ToHttp(http));
        routes.MapPost("/email-otp/send-verification-otp", (EmailChallengeRequest input, IPasswordlessService service, HttpContext http) =>
            service.SendAsync(input, http.RequestAborted).ToHttp(http));
        routes.MapPost("/email-otp/request-password-reset", (EmailRequest input, IPasswordlessService service, HttpContext http) =>
            service.SendAsync(new(input.Email!, "forget-password"), http.RequestAborted).ToHttp(http));
        routes.MapPost("/email-otp/request-email-change", (EmailChallengeRequest input, IPasswordlessService service, HttpContext http) =>
            service.SendAsync(input with { Type = "change-email" }, http.RequestAborted).ToHttp(http));
        foreach (var (path, type) in new[] { ("verify-email", "email-verification"), ("reset-password", "forget-password"), ("change-email", "change-email") })
            routes.MapPost("/email-otp/" + path, (EmailRedemption input, IPasswordlessService service, HttpContext http) =>
                service.ConfirmAsync(type, input, http.RequestAborted).ToHttp(http));
    }
}
