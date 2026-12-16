using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Auth.AspNetCore;

using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public static partial class Endpoints
{
    /// <summary>Register the explicit ApiKey authentication scheme for resource endpoints.</summary>
    public static AuthenticationBuilder AddAuthApiKey(this AuthenticationBuilder builder) =>
        builder.AddScheme<AuthenticationSchemeOptions, ApiKeyHandler>("ApiKey", null);
}

internal sealed class ApiKeyHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger,
    UrlEncoder encoder, IApiKeyService keys) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("X-Api-Key", out var values)) return AuthenticateResult.NoResult();
        if (values.Count != 1 || values[0] is not { } value) return AuthenticateResult.Fail("Invalid key header.");
        var result = await keys.VerifyAsync(value, [], Context.RequestAborted);
        if (result.Value is not { } key)
        {
            if (result.RetryAfterSeconds is int seconds) Response.Headers.RetryAfter = seconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
            return AuthenticateResult.Fail("Invalid or unavailable key.");
        }
        var identity = new ClaimsIdentity(Scheme.Name);
        if (key.UserId is Guid user) identity.AddClaim(new(ClaimTypes.NameIdentifier, user.ToString()));
        if (key.OrganizationId is Guid organization) identity.AddClaim(new("organization_id", organization.ToString()));
        identity.AddClaim(new("config_id", key.ConfigId));
        identity.AddClaim(new("tenant_id", key.TenantId.ToString()));
        identity.AddClaim(new("key_id", key.KeyId.ToString()));
        foreach (var permission in key.Permissions) identity.AddClaim(new("scope", permission));
        return AuthenticateResult.Success(new(new ClaimsPrincipal(identity), Scheme.Name));
    }
}
