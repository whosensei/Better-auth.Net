namespace Auth.Social;

internal sealed record Provider(string Name, ProviderCredentials Credentials, SocialPolicy Policy,
    string Issuer, string Authorize, string Token, string Keys)
{
    internal string Scope => string.Join(" ", (Name == "microsoft"
        ? new[] { "openid", "profile", "email", "User.Read", "offline_access" }
        : new[] { "openid", "profile", "email" }).Concat(Credentials.Scopes).Distinct());

    internal string ConfigurationHash => OpaqueToken.Hash($"{Issuer}\n{Credentials.ClientId}\n{Policy.Callback}\n{Policy.RequireMfa}");

    internal static Provider? Resolve(SocialPolicy? policy, string name)
    {
        if (policy == null) return null;
        var callback = policy.Callback;
        if (!callback.IsAbsoluteUri || (callback.Scheme != "https" && !(callback.IsLoopback && callback.Scheme == "http"))
            || callback.Fragment != "" || callback.UserInfo != "" || callback.Query != "")
            throw new InvalidOperationException("Use a fixed HTTPS social callback without query or fragment.");

        var directory = $"https://login.microsoftonline.com/{policy.MicrosoftDirectoryId:D}";
        var provider = name switch
        {
            "google" when policy.Google != null => new Provider(name, policy.Google, policy,
                "https://accounts.google.com", "https://accounts.google.com/o/oauth2/v2/auth",
                "https://oauth2.googleapis.com/token", "https://www.googleapis.com/oauth2/v3/certs"),
            "microsoft" when policy.Microsoft != null && policy.MicrosoftDirectoryId != Guid.Empty =>
                new Provider(name, policy.Microsoft, policy, directory + "/v2.0", directory + "/oauth2/v2.0/authorize",
                    directory + "/oauth2/v2.0/token", directory + "/discovery/v2.0/keys"),
            _ => null
        };
        return provider != null && !string.IsNullOrWhiteSpace(provider.Credentials.ClientId)
            && !string.IsNullOrWhiteSpace(provider.Credentials.Secret) ? provider : null;
    }
}
