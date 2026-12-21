using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Auth.AspNetCore;

using System.Net;

internal static class EnterpriseRoutes
{
    internal static void Map(RouteGroupBuilder routes)
    {
        routes.MapPost("/sso/register", (ProviderRegistration input, IProviderManagement service, HttpContext http) =>
            service.RegisterAsync(input, http.RequestAborted).ToHttp(http));
        routes.MapGet("/sso/providers/{id}", (string id, IProviderManagement service, HttpContext http) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            return service.GetAsync(id, http.RequestAborted).ToHttp(http);
        });
        routes.MapPatch("/sso/providers/{id}", (string id, ProviderUpdate update, IProviderManagement service, HttpContext http) =>
            service.UpdateAsync(id, update, http.RequestAborted).ToHttp(http));
        routes.MapPost("/sso/verify-domain/{id}", (string id, IProviderManagement service, HttpContext http) =>
            service.VerifyAsync(id, http.RequestAborted).ToHttp(http));
        routes.MapPost("/sso/delete-provider/{id}", (string id, IProviderManagement service, HttpContext http) =>
            service.DeleteAsync(id, http.RequestAborted).ToHttp(http));
        routes.MapGet("/sso/providers", (string? domain, IEnterpriseService service, HttpContext http) =>
            service.ListAsync(domain, http.RequestAborted).ToHttp(http));
        routes.MapPost("/sign-in/sso", (EnterpriseRequest request, IEnterpriseService service, HttpContext http) =>
            service.BeginAsync(request, http.RequestAborted).ToHttp(http));
        routes.MapGet("/sso/callback", (string state, string code, IEnterpriseService service, HttpContext http) =>
            service.CompleteAsync(new("", state, code), http.RequestAborted).ToHttp(http));
        routes.MapGet("/sso/callback/{providerId}", async (string providerId, string? state, string code,
            IEnterpriseService service, HttpContext http) =>
        {
            if (state != null)
                return await service.CompleteAsync(new(providerId, state, code), http.RequestAborted).ToHttp(http);
            if (code.Length is 0 or > 8192) return Results.BadRequest();
            http.Response.Headers.CacheControl = "no-store";
            http.Response.Headers["Referrer-Policy"] = "no-referrer";
            var result = await service.InitiateAsync(providerId, http.RequestAborted);
            return result.Value == null ? Results.StatusCode(result.StatusCode) : Results.Redirect(result.Value.AbsoluteUri);
        });
        routes.MapGet("/sso/saml2/sp/metadata/{providerId}", async (string providerId, IEnterpriseService service, HttpContext http) =>
        {
            var result = await service.MetadataAsync(providerId, http.RequestAborted);
            return result.Value == null ? Results.StatusCode(result.StatusCode) : Results.Text(result.Value, "application/samlmetadata+xml");
        });
        routes.MapPost("/sso/saml2/logout/{providerId}", async (string providerId, ISamlLogout logout, HttpContext http) =>
            LogoutForm(await logout.BeginAsync(providerId, http.RequestAborted), http));
        routes.MapPost("/sso/saml2/slo/{providerId}", (string providerId, HttpContext http) =>
            Receive(providerId, http, null, true));
        routes.MapPost("/sso/saml2/finish/{providerId}", (string providerId, HttpContext http, IEnterpriseService service) =>
            Receive(providerId, http, service, true));
        routes.MapPost("/sso/saml2/sp/acs/{providerId}", (string providerId, HttpContext http) => Receive(providerId, http, null));
        routes.MapPost("/sso/saml2/verify/{providerId}", (string providerId, HttpContext http, IEnterpriseService service) =>
            Receive(providerId, http, service));
    }

    private static async Task<IResult> Receive(string providerId, HttpContext http, IEnterpriseService? service, bool logout = false)
    {
        var request = http.Request;
        http.Response.Headers.CacheControl = "no-store";
        if (!request.IsHttps || request.ContentLength is null or > 400000 ||
            !string.Equals(request.ContentType?.Split(';')[0], "application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
            return Results.BadRequest();
        var form = await request.ReadFormAsync(http.RequestAborted);
        var state = form["RelayState"].ToString();
        var response = form["SAMLResponse"].ToString();
        if (logout && form.ContainsKey("SAMLRequest")) response = form["SAMLRequest"].ToString();
        if (service != null && logout)
        {
            var handler = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<ISamlLogout>(http.RequestServices);
            return LogoutForm(await handler.ReceiveAsync(providerId, response, state, http.RequestAborted), http);
        }
        if (service != null)
            return await service.CompleteAsync(new(providerId, state, response, true), http.RequestAborted).ToHttp(http);
        // The cross-site POST never authenticates. Resume same-origin with the Lax correlation cookie.
        http.Response.Headers.ContentSecurityPolicy = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
        return Results.Content($"""
            <form method="post" action="/api/auth/sso/saml2/{(logout ? "finish" : "verify")}/{Uri.EscapeDataString(providerId)}">
            <input type="hidden" name="RelayState" value="{WebUtility.HtmlEncode(state)}">
            <input type="hidden" name="SAMLResponse" value="{WebUtility.HtmlEncode(response)}">
            <button>Continue sign-in</button></form>
            """, "text/html");
    }

    private static IResult LogoutForm(AuthResult<SamlPost> result, HttpContext http)
    {
        if (result.Value is not { } post) return Results.StatusCode(result.StatusCode);
        http.Response.Headers.ContentSecurityPolicy = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action " +
            post.Destination.GetLeftPart(UriPartial.Authority);
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
        return Results.Content($"""
            <form method="post" action="{WebUtility.HtmlEncode(post.Destination.AbsoluteUri)}">
            <input type="hidden" name="RelayState" value="{WebUtility.HtmlEncode(post.RelayState)}">
            <input type="hidden" name="{post.Field}" value="{WebUtility.HtmlEncode(post.Message)}">
            <button>Complete sign-out</button></form>
            """, "text/html");
    }
}
