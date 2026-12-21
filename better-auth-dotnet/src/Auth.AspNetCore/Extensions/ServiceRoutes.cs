using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Auth.Core.Sessions;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.AspNetCore;

internal static class ServiceRoutes
{
    internal static void MapOperations(this RouteGroupBuilder group, IServiceProvider services)
    {
        group.MapPost("/update-user", (IAccountService service, HttpContext http, UpdateProfileRequest input) =>
            service.UpdateProfileAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/delete-user", (IAccountService service, HttpContext http, DeleteAccountRequest input) =>
            service.RequestDeletionAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/delete-user/confirm", (IAccountService service, HttpContext http, ConfirmEmailRequest input) =>
            service.ConfirmDeletionAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/sign-up/email", (IAuthService service, HttpContext http, SignUpRequest input) =>
            service.SignUpAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/sign-in/email", (IAuthService service, HttpContext http, SignInRequest input) =>
            service.SignInAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/sign-out", (IAuthService service, HttpContext http) =>
            service.SignOutAsync(http.RequestAborted).ToHttp(http));
        group.MapPost("/change-password", (ICredentialManagement service, HttpContext http, ChangePasswordRequest input) =>
            service.ChangePasswordAsync(input, http.RequestAborted).ToHttp(http));
        group.MapGet("/get-session", (ISessionService service, HttpContext http) =>
            service.GetSessionAsync(http.RequestAborted).ToHttp(http));
        var available = services.GetRequiredService<IServiceProviderIsService>();
        if (available.IsService(typeof(IMultiSessionService)))
        {
            group.MapGet("/multi-session/list-device-sessions", (IMultiSessionService service, HttpContext http) =>
                service.ListDeviceSessionsAsync(http.RequestAborted).ToHttp(http));
            group.MapPost("/multi-session/set-active", (IMultiSessionService service, HttpContext http, DeviceSessionRequest request) =>
                service.SetActiveSessionAsync(request, http.RequestAborted).ToHttp(http));
            group.MapPost("/multi-session/revoke", (IMultiSessionService service, HttpContext http, DeviceSessionRequest request) =>
                service.RevokeDeviceSessionAsync(request, http.RequestAborted).ToHttp(http));
        }
        group.MapGet("/list-sessions", (ISessionService service, HttpContext http) =>
            service.ListSessionsAsync(http.RequestAborted).ToHttp(http));
        group.MapPost("/refresh-session", (ISessionService service, HttpContext http) =>
            service.RefreshSessionAsync(http.RequestAborted).ToHttp(http));
        group.MapPost("/revoke-session", (ISessionService service, HttpContext http, RevokeSessionRequest request) =>
            service.RevokeSessionAsync(request, http.RequestAborted).ToHttp(http));
        group.MapPost("/revoke-other-sessions", (ISessionService service, HttpContext http) =>
            service.RevokeOtherSessionsAsync(http.RequestAborted).ToHttp(http));
        group.MapPost("/revoke-sessions", (ISessionService service, HttpContext http) =>
            service.RevokeAllSessionsAsync(http.RequestAborted).ToHttp(http));
        group.MapPost("/invitations/accept", (IInvitationService service, HttpContext http, AcceptInvitationRequest request) =>
            service.AcceptInvitationAsync(request, http.RequestAborted).ToHttp(http));
        if (available.IsService(typeof(IUsernameService)))
        {
            group.MapPost("/sign-in/username", (IUsernameService service, HttpContext http, UsernameSignInRequest input) =>
                service.SignInAsync(input, http.RequestAborted).ToHttp(http));
            group.MapPost("/is-username-available", (IUsernameService service, HttpContext http, UsernameRequest input) =>
                service.IsUsernameAvailableAsync(input, http.RequestAborted).ToHttp(http));
        }
        if (available.IsService(typeof(IAccessTokenCodec)))
        {
            group.MapPost(ApplicationTokenService.ExchangeRoute, (IApplicationTokenService service, HttpContext http) =>
                service.ExchangeAsync(http.RequestAborted).ToHttp(http));
            group.MapPost(ApplicationTokenService.RefreshRoute, (IApplicationTokenService service, HttpContext http, RefreshTokenRequest input) =>
                service.RefreshAsync(input, http.RequestAborted).ToHttp(http));
        }
    }
}
