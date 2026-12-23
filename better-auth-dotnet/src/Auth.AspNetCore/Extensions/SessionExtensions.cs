using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace Auth.AspNetCore;

internal sealed record RequestSession(OperationContext Client);

public static partial class Endpoints
{
    /// <summary>Read the tenant session already authenticated for this GET, including limits and audit.
    /// For display only. Use ISessionService for fresh verification after changes.</summary>
    public static Task<AuthResult<CurrentSession>> GetRequestSessionAsync(this HttpContext http)
    {
        if (http.Features.Get<RequestSession>() is not { Client: var client } ||
            client.ValidatedSession is not { } session || !HttpMethods.IsGet(http.Request.Method) ||
            http.User.Identity?.IsAuthenticated != true || !http.User.HasClaim("sid", session.Id.ToString()) ||
            !http.User.HasClaim("tenant_id", session.TenantId.ToString()))
            return Task.FromResult(new AuthResult<CurrentSession>(401, default));
        return OperationRunner.ReadSnapshotAsync(http.RequestServices, client);
    }

    /// <summary>Registers the tenant session scheme for ASP.NET Core authorization policies.</summary>
    public static AuthenticationBuilder AddAuthSession(this AuthenticationBuilder builder) =>
        builder.AddScheme<AuthenticationSchemeOptions, SessionHandler>("Auth", null);
}
