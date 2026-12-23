using Auth.Core.Users;
using Microsoft.AspNetCore.Http;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Auth.Core;
using Auth.SqlServer;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Auth.AspNetCore;

internal sealed class SessionHandler(IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger, UrlEncoder encoder, AuthDb db, Domain domain, SessionReader sessions, SessionSlider slider,
    IOptions<ExternalUserOptions> externalUsers, IUserService users, SessionBearer? bearer = null)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (Context.GetEndpoint()?.Metadata.GetMetadata<AllowImpersonation>() != null)
        {
            if (Request.RouteValues["slug"] is not string target || !Request.Cookies.ContainsKey(PlatformSessions.Cookie))
                return AuthenticateResult.NoResult();
            var delegated = await users.GetImpersonationAsync(target, Context.RequestAborted);
            if (delegated.Value is not { } current || current.Session.ImpersonatedBy == null ||
                !await db.BindAsync(target, Context.RequestAborted))
                return AuthenticateResult.Fail("Invalid impersonation.");
            return Ticket(current.User, current.Session, db.Current!.Id, "impersonation");
        }
        if (bearer != null && Request.Path.StartsWithSegments("/api/auth/scim/v2")) return AuthenticateResult.NoResult();
        if (!Request.Cookies.ContainsKey(SessionCookie.Name) &&
            (bearer == null || !Request.Cookies.ContainsKey(bearer.CookieName)) &&
            !Request.Headers.ContainsKey("Authorization"))
            return AuthenticateResult.NoResult();
        var slug = TenantHost.Resolve(Request.Host.Host, domain.Value);
        if (!RequestGuard.IsSameOriginHttps(Context) || slug == null || !await db.BindAsync(slug, Context.RequestAborted))
            return AuthenticateResult.Fail("Invalid tenant request.");

        var client = WebClient.Open(Context, domain.Value);
        if (await sessions.NormalizeAsync(client) is { } failure)
        {
            rejection = failure;
            return AuthenticateResult.Fail("Conflicting or invalid session credentials.");
        }
        var display = await sessions.DisplayAsync(client);
        if (display == null)
            return AuthenticateResult.Fail("Invalid or expired session.");

        var session = display.Session;
        var ticket = Ticket(display.User, ProfileMapping.Session(session, session.Id),
            session.TenantId, sessions.AuthenticationMethod(session), display.HasPassword);
        if (ticket.Succeeded && HttpMethods.IsGet(Request.Method))
            Context.Features.Set(new RequestSession(client));
        // Wait for the endpoint outcome before extending an ordinary protected request.
        if (ticket.Succeeded && client.Authorization == null)
            Response.OnStarting(async () =>
            {
                if (Response.StatusCode is >= 200 and < 300)
                {
                    await slider.TryRenewAsync(client);
                    client.Publish();
                }
            });
        return ticket;
    }

    private AuthFailure? rejection;

    protected override Task HandleChallengeAsync(AuthenticationProperties properties) =>
        rejection == null ? base.HandleChallengeAsync(properties) :
            rejection.As<object>().ToHttp(Context).ExecuteAsync(Context);

    private AuthenticateResult Ticket(UserResponse user, SessionResponse session, Guid tenantId, string method,
        bool hasPassword = false)
    {
        var classification = UserClassification.Resolve(user.IsExternal,
            user.ExternalType, externalUsers.Value.Types);
        if (classification == null)
            return AuthenticateResult.Fail("Unrecognized user classification.");

        Context.Features.Set(new TenantUser(tenantId, session.UserId, classification));
        var identity = new ClaimsIdentity(Scheme.Name);
        identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, session.UserId.ToString()));
        identity.AddClaim(new Claim(ClaimTypes.Name, user.Name));
        if (user.Username != null) identity.AddClaim(new Claim("preferred_username", user.Username));
        identity.AddClaim(new Claim(ClaimTypes.Email, user.Email));
        identity.AddClaim(new Claim("email_verified", user.EmailVerified ? "true" : "false"));
        identity.AddClaim(new Claim("has_password", hasPassword ? "true" : "false"));
        identity.AddClaim(new Claim("two_factor_enabled", user.TwoFactorEnabled ? "true" : "false"));
        identity.AddClaim(new Claim("amr", method));
        if (session.ImpersonatedBy is Guid admin) identity.AddClaim(new Claim("impersonated_by", admin.ToString()));
        identity.AddClaim(new Claim("sid", session.Id.ToString()));
        identity.AddClaim(new Claim("tenant_id", tenantId.ToString()));
        identity.AddClaim(new Claim("user_type", classification.Category));
        if (user.ExternalType != null)
            identity.AddClaim(new Claim("external_type", user.ExternalType));
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name));
    }
}
