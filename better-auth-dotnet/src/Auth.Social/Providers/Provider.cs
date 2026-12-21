namespace Auth.Social;

internal sealed record Provider(string Name, ProviderCredentials Credentials, SocialPolicy Policy,
    string Issuer, string Authorize, string Token, string Keys, GenericOAuthProvider? Generic = null,
    string? ProfileEndpoint = null, string? LogoutEndpoint = null)
{
    internal Uri Callback => Generic?.Callback ?? Policy.Callback;
    internal string Scope => Generic is { } config
        ? string.Join(" ", (config.Scopes ?? (config.OpenIdConnect ? ["openid", "profile", "email"] : Array.Empty<string>()))
            .Concat(Credentials.Scopes).Distinct())
        : string.Join(" ", (Name == "microsoft"
        ? new[] { "openid", "profile", "email", "User.Read", "offline_access" }
        : new[] { "openid", "profile", "email" }).Concat(Credentials.Scopes).Distinct());

    internal string ConfigurationHash => Generic is { } g
        ? OpaqueToken.Hash(System.Text.Json.JsonSerializer.Serialize(new
        {
            Name, Issuer, Credentials.ClientId, Callback, Policy.RequireMfa, Scope,
            g.IdTokenAlgorithm, g.UserInfoScheme, g.Authorization, g.Token, g.Jwks, g.UserInfo, g.Discovery, g.DiscoveryOrigins, g.OpenIdConnect,
            g.TrustVerifiedEmail, g.DisableSignUp, g.DisableImplicitSignUp, g.AllowIdpInitiated, g.AllowDirectIdToken, g.FetchUserInfo, g.FormPost,
            g.BasicAuthentication, g.AuthorizationParameters, g.Revision
        }))
        : OpaqueToken.Hash($"{Issuer}\n{Credentials.ClientId}\n{Policy.Callback}\n{Policy.RequireMfa}");

    // Bind explicit consent to the one-use request without changing the provider hash used by sessions.
    internal string SignUpHash => OpaqueToken.Hash("signup:" + ConfigurationHash);

    internal static Provider Create(SocialPolicy policy, GenericOAuthProvider config)
    {
        if (config.Callback != null) ValidateCallback(config.Callback);
        if (config.PostLogoutRedirect != null) ValidateCallback(config.PostLogoutRedirect);
        var id = config.Id;
        if (id is not { Length: > 0 and <= 64 } || id is "google" or "microsoft" ||
            id.Any(c => !char.IsAsciiLetterLower(c) && !char.IsAsciiDigit(c) && c is not ('-' or '_')) ||
            string.IsNullOrWhiteSpace(config.Credentials.ClientId) || string.IsNullOrWhiteSpace(config.Credentials.Secret) ||
            config.AccessTokenLifetime is { } lifetime && (lifetime <= TimeSpan.Zero || lifetime > TimeSpan.FromDays(3650)))
            throw new InvalidOperationException("Invalid generic OAuth provider configuration.");
        foreach (var uri in new[] { config.Issuer, config.Authorization, config.Token, config.Jwks,
                     config.UserInfo, config.Discovery, config.EndSession }.Concat(config.DiscoveryOrigins))
            if (uri != null && (!uri.IsAbsoluteUri || uri.Scheme != "https" || uri.UserInfo != "" || uri.Fragment != ""))
                throw new InvalidOperationException("OAuth endpoints must use trusted HTTPS URLs.");
        if (config.HmacBytes == 0 && config.IdTokenAlgorithm is not ("RS256" or "PS256" or "ES256") ||
            config.HmacBytes > 0 && (config.AllowDirectIdToken ||
                System.Text.Encoding.UTF8.GetByteCount(config.Credentials.Secret) < config.HmacBytes) ||
            config.Issuer.Query != "" || config.Authorization?.Query.Length > 0 ||
            config.EndSession?.Query.Length > 0 || config.AuthorizationParameters?.Keys.Any(OAuthProtocol.Reserved) == true ||
            (config.TokenHeaders?.Keys ?? []).Concat(config.DiscoveryHeaders?.Keys ?? []).Any(k => !k.StartsWith("X-", StringComparison.OrdinalIgnoreCase) ||
                k.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase)) == true)
            throw new InvalidOperationException("Invalid OAuth endpoint or parameter override.");
        var provider = new Provider(id, config.Credentials, policy, config.Issuer.OriginalString,
            config.Authorization?.AbsoluteUri ?? "", config.Token?.AbsoluteUri ?? "", config.Jwks?.AbsoluteUri ?? "",
            config, config.UserInfo?.AbsoluteUri, config.EndSession?.AbsoluteUri);
        if (config.OpenIdConnect && !provider.Scope.Split(' ').Contains("openid") ||
            !config.OpenIdConnect && (config.Authorization == null || config.Token == null ||
                config.UserInfo == null && config.GetUserInfo == null || config.AllowDirectIdToken))
            throw new InvalidOperationException("Missing OAuth endpoints or required OIDC scope.");
        return provider;
    }

    private static void ValidateCallback(Uri callback)
    {
        if (!callback.IsAbsoluteUri || (callback.Scheme != "https" && !(callback.IsLoopback && callback.Scheme == "http"))
            || callback.Fragment != "" || callback.UserInfo != "" || callback.Query != "")
            throw new InvalidOperationException("Use a fixed HTTPS social callback without query or fragment.");
    }

    internal static Provider? Resolve(SocialPolicy? policy, string name)
    {
        if (policy == null) return null;
        ValidateCallback(policy.Callback);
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
