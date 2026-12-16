namespace Auth.Enterprise;

/// <summary>Trusted tenant configuration. Directory-bound providers require SCIM assignment.</summary>
public sealed record EnterpriseProvider(string Id, string Domain, string Issuer, string Audience, Uri Login,
    Uri Callback, OidcEndpoints? Oidc = null, string? SigningCertificatePem = null, string? Directory = null,
    bool AllowRegistration = false, bool RequireMfa = false, Uri? Logout = null, bool AllowIdpInitiated = false, string? Generation = null,
    bool AllowFirstLoginBinding = false)
{
    internal string Authority => OpaqueToken.Hash($"{Id}\n{Issuer}\n{Audience}\n{Domain}\n{Directory}");
    internal string Policy => OpaqueToken.Hash($"{Authority}\n{Login}\n{Callback}\n{Oidc?.Keys}\n{Oidc?.Token}\n{SigningCertificatePem}\n{RequireMfa}\n{AllowRegistration}\n{Logout}\n{AllowIdpInitiated}\n{Generation}{(AllowFirstLoginBinding ? "\nfirst-login" : "")}");
    /// <inheritdoc/>
    public override string ToString() => Id;
}

/// <summary>Explicitly pinned OIDC endpoints and confidential client secret.</summary>
public sealed record OidcEndpoints(Uri Token, Uri Keys, string ClientSecret)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(OidcEndpoints);
}

/// <summary>Host-managed federation trust registry.</summary>
public sealed class EnterpriseOptions
{
    /// <summary>Explicit tenant administrator grant. Disabled by default.</summary>
    public Func<Guid,Guid,bool> CanManage { get; set; } = (_, _) => false;
    /// <summary>Approve exact endpoints, domain and directory against trusted host policy.</summary>
    public Func<Guid,ProviderRegistration,bool> Approve { get; set; } = (_, _) => false;
    /// <summary>Resolve TXT records through the system resolvers or a trusted host adapter.</summary>
    public Func<string,CancellationToken,Task<string[]>> ResolveTxt { get; set; } = DomainVerification.ResolveAsync;
    /// <summary>Host-owned service provider signing and decryption key.</summary>
    public Func<Guid,string,System.Security.Cryptography.X509Certificates.X509Certificate2?> Certificate { get; set; } = (_, _) => null;
    /// <summary>Return enabled providers for a bound tenant.</summary>
    public Func<Guid,string,IReadOnlyList<EnterpriseProvider>> ForTenant { get; set; } = (_,_) => [];
}

/// <summary>Enterprise authentication registration.</summary>
public static class EnterpriseExtensions
{
    /// <summary>Back channel for token and key requests.</summary>
    public const string HttpClientName = "Auth.Enterprise";
    /// <summary>Enable OIDC and SAML providers.</summary>
    public static IServiceCollection AddEnterprise(this IServiceCollection services, Action<EnterpriseOptions> configure)
    {
        services.Configure(configure);
        services.AddHttpClient(HttpClientName, client =>
        {
            client.Timeout = TimeSpan.FromSeconds(10);
            client.MaxResponseContentBufferSize = 256 * 1024;
        }).RemoveAllLoggers().ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
            { AllowAutoRedirect = false, UseCookies = false });
        services.AddScoped<Registry>();
        services.AddScoped<IEnterpriseProvisioningPolicy>(s => s.GetRequiredService<Registry>());
        services.AddScoped<IProviderManagement, ProviderManagement>();
        services.AddScoped<DomainVerification>();
        services.AddScoped<ISignInPolicy>(s => s.GetRequiredService<Registry>());
        services.AddScoped<IDirectorySignInPolicy>(s => s.GetRequiredService<Registry>());
        services.AddScoped<IEnterpriseService, EnterpriseService>();
        services.AddScoped<Federation>();
        services.AddScoped<ISamlLogout, SamlLogout>();
        services.AddScoped<LogoutHandler>();
        return services;
    }
}

internal sealed class Registry(IPluginTenant tenant, IOptionsSnapshot<EnterpriseOptions> options, IEnumerable<IProviderStore> stores, IEnumerable<IPluginProtection> protectors) : ISignInPolicy, IDirectorySignInPolicy, IEnterpriseProvisioningPolicy
{
    private readonly Lazy<IReadOnlyList<EnterpriseProvider>> providers = new(() =>
        DomainVerification.Enabled(options.Value, tenant, stores.SingleOrDefault(), protectors.SingleOrDefault()));
    internal System.Security.Cryptography.X509Certificates.X509Certificate2? Certificate(string id) =>
        options.Value.Certificate(tenant.Id, id);
    public IEnumerable<string> FirstLoginDomains => providers.Value
        .Where(p => p.AllowFirstLoginBinding && p.Directory == null && Validate(p) != null)
        .Select(p => p.Domain);

    public IEnumerable<string> ConfiguredNames => [];
    public IEnumerable<string> EnabledHashes => providers.Value.Select(p => p.Policy);
    public string? DirectoryFor(string hash) => providers.Value.SingleOrDefault(p => p.Policy == hash)?.Directory;
    public bool RequiresMfa(string hash) => providers.Value.Any(p => p.Policy == hash && p.RequireMfa);

    internal EnterpriseInfo[] List(string? domain) => providers.Value
        .Where(p => (domain == null || string.Equals(domain, p.Domain, StringComparison.OrdinalIgnoreCase)) && Get(p.Id) != null)
        .Select(p => new EnterpriseInfo(p.Id, p.Oidc == null ? "saml" : "oidc", p.Domain)).ToArray();

    internal EnterpriseProvider? Get(string id)
    {
        return Validate(providers.Value.SingleOrDefault(x => x.Id == id));
    }

    internal static EnterpriseProvider? Validate(EnterpriseProvider? p)
    {
        static bool Secure(Uri? uri) => uri != null && uri.IsAbsoluteUri && uri.Scheme == "https" && uri.UserInfo == "" && uri.Fragment == "";
        var id = p?.Id;
        if (p == null || string.IsNullOrWhiteSpace(id) || id.Length > 64 ||
            id.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-') || !Secure(p.Callback) || !Secure(p.Login) ||
            p.Logout != null && !Secure(p.Logout) || p.Login.Query != "" || string.IsNullOrWhiteSpace(p.Audience) || string.IsNullOrWhiteSpace(p.Issuer) ||
            (p.Oidc == null) == string.IsNullOrWhiteSpace(p.SigningCertificatePem) ||
            p.Oidc is { } o && (!Secure(o.Token) || !Secure(o.Keys) || string.IsNullOrWhiteSpace(o.ClientSecret)))
            return null;
        return p;
    }
}
