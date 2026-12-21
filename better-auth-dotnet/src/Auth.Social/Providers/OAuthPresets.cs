using System.Text.Json;

namespace Auth.Social;

/// <summary>Provider defaults. Override using a with expression for the registered client.</summary>
public static class OAuthPresets
{
    /// <summary>Keycloak realm issuer including the realm path.</summary>
    public static GenericOAuthProvider Keycloak(Uri issuer, ProviderCredentials client) =>
        new("keycloak", client, new(issuer.AbsoluteUri.TrimEnd('/')));

    /// <summary>Okta authorization server issuer.</summary>
    public static GenericOAuthProvider Okta(Uri issuer, ProviderCredentials client) =>
        new("okta", client, new(issuer.AbsoluteUri.TrimEnd('/')));

    /// <summary>Auth0 issuer including its trailing slash.</summary>
    public static GenericOAuthProvider Auth0(Uri issuer, ProviderCredentials client) =>
        new("auth0", client, new(issuer.AbsoluteUri.TrimEnd('/') + "/"));

    /// <summary>One Microsoft Entra directory. The common endpoint is deliberately unavailable.</summary>
    public static GenericOAuthProvider MicrosoftEntraId(Guid directory, ProviderCredentials client) =>
        directory == Guid.Empty ? throw new ArgumentException("Specify a directory.", nameof(directory)) :
        new("microsoft-entra-id", client, new($"https://login.microsoftonline.com/{directory:D}/v2.0"))
        { UserInfo = new("https://graph.microsoft.com/oidc/userinfo") };

    /// <summary>Sign in with Slack.</summary>
    public static GenericOAuthProvider Slack(ProviderCredentials client) =>
        new("slack", client, new("https://slack.com"))
        {
            Authorization = new("https://slack.com/openid/connect/authorize"),
            Token = new("https://slack.com/api/openid.connect.token"),
            Jwks = new("https://slack.com/openid/connect/keys"),
            UserInfo = new("https://slack.com/api/openid.connect.userInfo"), FetchUserInfo = true
        };

    /// <summary>LINE web login with channel-secret ID token validation.</summary>
    public static GenericOAuthProvider Line(ProviderCredentials client) =>
        new("line", client, new("https://access.line.me"))
        {
            Authorization = new("https://access.line.me/oauth2/v2.1/authorize"),
            Token = new("https://api.line.me/oauth2/v2.1/token"),
            UserInfo = new("https://api.line.me/oauth2/v2.1/userinfo"), IdTokenAlgorithm = "HS256"
        };

    /// <summary>Gumroad account profile.</summary>
    public static GenericOAuthProvider Gumroad(ProviderCredentials client) =>
        new("gumroad", client, new("https://gumroad.com"))
        {
            OpenIdConnect = false, Scopes = ["view_profile"],
            Authorization = new("https://gumroad.com/oauth/authorize"), Token = new("https://api.gumroad.com/oauth/token"),
            UserInfo = new("https://api.gumroad.com/v2/user"),
            MapProfile = (body, _) =>
            {
                var user = Child(body, "user");
                return Task.FromResult(new OAuthProfile(Field(user, "user_id"), Field(user, "email"), Field(user, "name")));
            }
        };

    /// <summary>HubSpot. Supply a credential-safe profile transport for its token inspection endpoint.</summary>
    public static GenericOAuthProvider HubSpot(ProviderCredentials client, Func<string, CancellationToken, Task<JsonElement>> inspect) =>
        new("hubspot", client, new("https://app.hubspot.com"))
        {
            OpenIdConnect = false, Scopes = ["oauth"], GetUserInfo = inspect,
            Authorization = new("https://app.hubspot.com/oauth/authorize"),
            Token = new("https://api.hubapi.com/oauth/v1/token"),
            MapProfile = (body, _) => Task.FromResult(new OAuthProfile(
                Field(body, "user_id") ?? Field(Child(body, "signed_access_token"), "userId"), Field(body, "user"), Field(body, "user")))
        };

    /// <summary>Patreon v2 identity.</summary>
    public static GenericOAuthProvider Patreon(ProviderCredentials client) =>
        new("patreon", client, new("https://www.patreon.com"))
        {
            OpenIdConnect = false, Scopes = ["identity[email]"],
            Authorization = new("https://www.patreon.com/oauth2/authorize"),
            Token = new("https://www.patreon.com/api/oauth2/token"),
            UserInfo = new("https://www.patreon.com/api/oauth2/v2/identity?fields[user]=email,full_name,image_url,is_email_verified"),
            MapProfile = (body, _) =>
            {
                var data = Child(body, "data");
                var fields = Child(data, "attributes");
                return Task.FromResult(new OAuthProfile(Field(data, "id"), Field(fields, "email"), Field(fields, "full_name"),
                    Child(fields, "is_email_verified").ValueKind == JsonValueKind.True, Field(fields, "image_url")));
            }
        };

    /// <summary>Yandex login profile.</summary>
    public static GenericOAuthProvider Yandex(ProviderCredentials client) =>
        new("yandex", client, new("https://oauth.yandex.com"))
        {
            OpenIdConnect = false, Scopes = ["login:info", "login:email", "login:avatar"],
            Authorization = new("https://oauth.yandex.com/authorize"), Token = new("https://oauth.yandex.com/token"),
            UserInfo = new("https://login.yandex.ru/info?format=json"), UserInfoScheme = "OAuth",
            MapProfile = (body, _) => Task.FromResult(new OAuthProfile(Field(body, "id"), Field(body, "default_email"),
                Field(body, "real_name") ?? Field(body, "display_name")))
        };

    private static string? Field(JsonElement body, string name) => OAuthProtocol.Field(body, name);
    private static JsonElement Child(JsonElement body, string name) =>
        body.ValueKind == JsonValueKind.Object && body.TryGetProperty(name, out var field) ? field : default;
}
