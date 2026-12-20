using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Auth.AspNetCore;

internal static class PhoneRoutes
{
    internal static void Map(RouteGroupBuilder routes)
    {
        routes.MapPost("/phone-number/send-otp", (PhoneRequest input, IPhoneNumberService service, HttpContext http) =>
            service.SendOtpAsync(input, http.RequestAborted).ToHttp(http));
        routes.MapPost("/phone-number/verify", (PhoneVerification input, IPhoneNumberService service, HttpContext http) =>
            service.VerifyAsync(input, http.RequestAborted).ToHttp(http));
        routes.MapPost("/sign-in/phone-number", (PhoneSignIn input, IPhoneNumberService service, HttpContext http) =>
            service.SignInAsync(input, http.RequestAborted).ToHttp(http));
        routes.MapPost("/phone-number/request-password-reset", (PhoneRequest input, IPhoneNumberService service, HttpContext http) =>
            service.RequestPasswordResetAsync(input, http.RequestAborted).ToHttp(http));
        routes.MapPost("/phone-number/reset-password", (PhoneReset input, IPhoneNumberService service, HttpContext http) =>
            service.ResetPasswordAsync(input, http.RequestAborted).ToHttp(http));
        routes.MapPost("/phone-number/remove", (PhoneRemoval input, IPhoneNumberService service, HttpContext http) =>
            service.RemoveAsync(input, http.RequestAborted).ToHttp(http));
    }
}
