using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Auth.GuestAccess;

internal sealed class GuestAuthentication(IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger, UrlEncoder encoder, GuestRequest guest)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var metadata = Context.GetEndpoint()?.Metadata;
        if (metadata?.GetMetadata<AllowGuestAttribute>() is null ||
            metadata.GetMetadata<IAllowAnonymous>() != null ||
            metadata.GetOrderedMetadata<IAuthorizeData>().Any(a => a is not AllowGuestAttribute &&
                (a.Policy != null || a.Roles != null || a.AuthenticationSchemes != null)) ||
            !(await Context.AuthenticateAsync("Auth")).None)
            return AuthenticateResult.NoResult();

        var read = HttpMethods.IsGet(Request.Method) || HttpMethods.IsHead(Request.Method);
        if (await guest.ValidateAsync(Context, !read) is not Guid tenant)
            return AuthenticateResult.NoResult();

        var identity = new ClaimsIdentity(Scheme.Name);
        identity.AddClaim(new("tenant_id", tenant.ToString()));
        return AuthenticateResult.Success(new(new ClaimsPrincipal(identity), Scheme.Name));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (!Response.Headers.ContainsKey("Retry-After")) return base.HandleChallengeAsync(properties);
        Response.StatusCode = StatusCodes.Status429TooManyRequests;
        return Task.CompletedTask;
    }
}
