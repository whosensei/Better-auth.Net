namespace Auth.Social;

/// <summary>Returns the configured providers for the validated tenant.</summary>
public sealed class SocialOptions
{
    /// <summary>Return null to disable social sign-in for this tenant.</summary>
    public Func<Guid, string, SocialPolicy?> ForTenant { get; set; } = (_, _) => null;
}

/// <summary>Fixed public callback and optional credentials for one application tenant.</summary>
public sealed class SocialPolicy
{
    /// <summary>Registered frontend callback URI, including its path.</summary>
    public required Uri Callback { get; init; }
    /// <summary>Additional OAuth and OpenID Connect clients for this tenant.</summary>
    public IReadOnlyList<GenericOAuthProvider> GenericOAuth { get; init; } = [];
    /// <summary>Google OAuth web application credentials.</summary>
    public ProviderCredentials? Google { get; init; }
    /// <summary>Microsoft Entra application credentials.</summary>
    public ProviderCredentials? Microsoft { get; init; }
    /// <summary>Only this Entra directory may issue Microsoft identities.</summary>
    public Guid MicrosoftDirectoryId { get; init; }
    /// <summary>Enforce local MFA even when tenant-wide enrollment is optional.</summary>
    public bool RequireMfa { get; init; } = true;
}

/// <summary>Server-side credentials. Load these from a secret store.</summary>
public sealed class ProviderCredentials(string clientId, string clientSecret)
{
    /// <summary>Additional OAuth scopes approved by the host.</summary>
    public IReadOnlyList<string> Scopes { get; init; } = [];

    /// <summary>Request Google offline access so the provider can issue a refresh token.</summary>
    public bool RequestOfflineAccess { get; init; }

    internal string ClientId => clientId;
    internal string Secret => clientSecret;
}
