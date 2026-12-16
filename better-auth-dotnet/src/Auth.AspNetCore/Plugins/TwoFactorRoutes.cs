using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Auth.AspNetCore;

internal static class TwoFactorRoutes
{
    internal static void Map(RouteGroupBuilder tenantRoutes)
    {
        var group = tenantRoutes.MapGroup("").WithMetadata(new ServiceOperation());
        group.MapGet("/two-factor/methods", (ITwoFactorService service, HttpContext http) =>
            service.GetMethodsAsync(http.RequestAborted).ToHttp(http));
        group.MapPost("/two-factor/enable", (ITwoFactorService service, HttpContext http, SetupRequest request) =>
            service.EnableAsync(request, http.RequestAborted).ToHttp(http));
        group.MapPost("/two-factor/disable", (ITwoFactorService service, HttpContext http, SetupRequest request) =>
            service.DisableAsync(request, http.RequestAborted).ToHttp(http));
        group.MapPost("/two-factor/send-otp", (ITwoFactorService service, HttpContext http, SendOtpRequest request) =>
            service.SendOtpAsync(request, http.RequestAborted).ToHttp(http));
        group.MapPost("/two-factor/challenge", (ITwoFactorService service, HttpContext http) =>
            service.BeginVerificationAsync(http.RequestAborted).ToHttp(http));
        foreach (var (path, method) in new[] { ("verify-totp", "totp"), ("verify-otp", "otp"), ("verify-backup-code", "recovery") })
            group.MapPost("/two-factor/" + path, (ITwoFactorService service, HttpContext http, VerifyChallengeRequest request) =>
                service.VerifyAsync(request with { Method = method }, http.RequestAborted).ToHttp(http));
        group.MapPost("/two-factor/get-totp-uri", (ITwoFactorService service, HttpContext http, FactorConfirmation request) =>
            service.GetTotpUriAsync(request, http.RequestAborted).ToHttp(http));
        group.MapPost("/two-factor/generate-backup-codes", (ITwoFactorService service, HttpContext http, FactorConfirmation request) =>
            service.GenerateBackupCodesAsync(request, http.RequestAborted).ToHttp(http));
        group.MapPost("/two-factor/forget-devices", (ITwoFactorService service, HttpContext http) =>
            service.ForgetDevicesAsync(http.RequestAborted).ToHttp(http));
    }
}
