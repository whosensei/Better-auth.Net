using Microsoft.AspNetCore.Authentication;

namespace Auth.AspNetCore;

public static partial class Endpoints
{
    /// <summary>Registers the tenant session scheme for ASP.NET Core authorization policies.</summary>
    public static AuthenticationBuilder AddAuthSession(this AuthenticationBuilder builder) =>
        builder.AddScheme<AuthenticationSchemeOptions, SessionHandler>("Auth", null);
}
