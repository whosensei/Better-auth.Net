using Auth.Social;

internal static class StudioSocialLogin
{
    internal static void AddStudioSocialLogin(this IServiceCollection services, IConfiguration settings)
    {
        var callback = new Uri("http://localhost:3210/auth/callback");
#if SOCIAL_TESTS
        services.AddSocialLogin(options => options.ForTenant = (_, slug) => slug == "studio"
            ? Auth.IntegrationTests.TestProvider.Policy(callback, generic: true) : null);
        services.AddHttpClient(SocialExtensions.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => new Auth.IntegrationTests.TestProvider());
#else
        ProviderCredentials? Credentials(string name) =>
            settings[$"Social:{name}:ClientId"] is { } id && settings[$"Social:{name}:ClientSecret"] is { } secret
                ? new ProviderCredentials(id, secret) : null;
        var keycloak = Credentials("Keycloak");
        var issuer = settings["Social:Keycloak:Issuer"];
        services.AddSocialLogin(options => options.ForTenant = (_, slug) => slug == "studio" ? new SocialPolicy
        {
            Callback = callback,
            GenericOAuth = keycloak != null && issuer != null ? [OAuthPresets.Keycloak(new Uri(issuer), keycloak)] : [],
            Google = Credentials("Google"),
            Microsoft = Credentials("Microsoft"),
            MicrosoftDirectoryId = Guid.TryParse(settings["Social:Microsoft:DirectoryId"], out var id) ? id : Guid.Empty
        } : null);
#endif
    }
}
