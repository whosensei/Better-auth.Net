using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Auth.AspNetCore;

internal static class PlatformRoutes
{
    internal static void MapAdministration(this RouteGroupBuilder group)
    {
        group.MapPost("/audit/search", (IAuditService service, AuditQuery query, HttpContext http) =>
            service.SearchAsync(query, http.RequestAborted).ToHttp(http));
        group.MapPost("/sign-in/email", (IPlatformAuthService service, HttpContext http, SignInRequest input) =>
            service.SignInAsync(input, http.RequestAborted).ToHttp(http));
        group.MapPost("/sign-out", (IPlatformAuthService service, HttpContext http) =>
            service.SignOutAsync(http.RequestAborted).ToHttp(http));
        group.MapGet("/tenants", (ITenantService service, HttpContext http, int offset = 0) =>
            service.ListTenantsAsync(offset, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants", (ITenantService service, HttpContext http, CreateTenantRequest input) =>
            service.CreateTenantAsync(input, http.RequestAborted).ToHttp(http));
        group.MapGet("/tenants/{slug}", (ITenantService service, HttpContext http, string slug) =>
            service.GetTenantAsync(slug, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/suspend", (ITenantService service, HttpContext http, string slug) =>
            service.SuspendTenantAsync(slug, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/reactivate", (ITenantService service, HttpContext http, string slug) =>
            service.ReactivateTenantAsync(slug, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/settings", (ITenantPolicyService service, HttpContext http, string slug, TenantSettingsRequest input) =>
            service.UpdateSettingsAsync(slug, input, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/policies", (ITenantPolicyService service, HttpContext http, string slug, PolicyUpdate input) =>
            service.UpdatePoliciesAsync(slug, input, http.RequestAborted).ToHttp(http));
        group.MapGet("/tenants/{slug}/users",
            (IUserService service, HttpContext http, string slug, [AsParameters] UserQuery input) =>
                service.ListUsersAsync(slug, input, http.RequestAborted).ToHttp(http));
        group.MapGet("/tenants/{slug}/users/{userId:guid}",
            (IUserService service, HttpContext http, string slug, Guid userId) =>
                service.GetUserAsync(slug, userId, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/users",
            (IUserService service, HttpContext http, string slug, CreateTenantUserRequest input) =>
                service.CreateUserAsync(slug, input, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/users/{userId:guid}/update",
            (IUserService service, HttpContext http, string slug, Guid userId, AdminUserUpdate input) =>
                service.UpdateUserAsync(slug, userId, input, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/users/{userId:guid}/set-password",
            (IUserService service, HttpContext http, string slug, Guid userId, SetUserPasswordRequest input) =>
                service.SetPasswordAsync(slug, userId, input, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/users/{userId:guid}/suspend",
            (IUserService service, HttpContext http, string slug, Guid userId, SuspensionRequest input) =>
                service.SuspendUserAsync(slug, userId, input, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/users/{userId:guid}/reactivate",
            (IUserService service, HttpContext http, string slug, Guid userId) =>
                service.ReactivateUserAsync(slug, userId, http.RequestAborted).ToHttp(http));
        group.MapGet("/tenants/{slug}/users/{userId:guid}/sessions",
            (IUserService service, HttpContext http, string slug, Guid userId) =>
                service.ListSessionsAsync(slug, userId, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/users/{userId:guid}/sessions/{sessionId:guid}/revoke",
            (IUserService service, HttpContext http, string slug, Guid userId, Guid sessionId) =>
                service.RevokeSessionAsync(slug, userId, sessionId, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/users/{userId:guid}/revoke-sessions",
            (IUserService service, HttpContext http, string slug, Guid userId) =>
                service.RevokeSessionsAsync(slug, userId, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/users/{userId:guid}/delete",
            (IUserService service, HttpContext http, string slug, Guid userId) =>
                service.DeleteUserAsync(slug, userId, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/users/{userId:guid}/impersonate",
            (IUserService service, HttpContext http, string slug, Guid userId) =>
                service.ImpersonateAsync(slug, userId, http.RequestAborted).ToHttp(http));
        group.MapGet("/tenants/{slug}/users/impersonation",
            (IUserService service, HttpContext http, string slug) =>
                service.GetImpersonationAsync(slug, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/users/impersonation/stop",
            (IUserService service, HttpContext http, string slug) =>
                service.StopImpersonationAsync(slug, http.RequestAborted).ToHttp(http));
        group.MapGet("/tenants/{slug}/invitations", (IInvitationService service, HttpContext http, string slug, int offset = 0) =>
            service.ListInvitationsAsync(slug, offset, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/invitations", (IInvitationService service, HttpContext http, string slug, InviteUserRequest input) =>
            service.InviteUserAsync(slug, input, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/invitations/{id:guid}/resend", (IInvitationService service, HttpContext http, string slug, Guid id) =>
            service.ResendInvitationAsync(slug, id, http.RequestAborted).ToHttp(http));
        group.MapPost("/tenants/{slug}/invitations/{id:guid}/revoke", (IInvitationService service, HttpContext http, string slug, Guid id) =>
            service.RevokeInvitationAsync(slug, id, http.RequestAborted).ToHttp(http));
    }
}
