namespace Auth.Enterprise;

using DnsClient;
using System.Text.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal sealed class ProviderManagement(IPluginRunner runner) : IProviderManagement
{
    private Task<AuthResult<T>> Manage<T>(string action, Func<DomainVerification,CancellationToken,Task<AuthResult<T>>> run,
        CancellationToken ct) => runner.RunAsync<DomainVerification,T>(new("/sso/" + action, action != "get-provider"), async (handler, client, token) =>
    {
        if (client.HasAuthorization || await client.CurrentAsync() is not { } session) return new(401, default);
        if (!session.User.EmailVerified || !handler.Allowed(session.User.Id)) return new(403, default);
        client.Audit.UserId = session.User.Id;
        return await run(handler, token);
    }, ct);

    public Task<AuthResult<DomainProof>> RegisterAsync(ProviderRegistration input, CancellationToken cancellation) =>
        Manage("register", (h, ct) => h.RegisterAsync(input, ct), cancellation);
    public Task<AuthResult<ProviderDetail>> GetAsync(string id, CancellationToken cancellation) =>
        Manage<ProviderDetail>("get-provider", (h, _) => Task.FromResult(h.Get(id)), cancellation);
    public Task<AuthResult<DomainProof>> UpdateAsync(string id, ProviderUpdate update, CancellationToken cancellation) =>
        Manage("update-provider", (h, ct) => h.UpdateAsync(id, update, ct), cancellation);
    public Task<AuthResult<Confirmation>> VerifyAsync(string id, CancellationToken cancellation) =>
        Manage("verify-domain", (h, ct) => h.VerifyAsync(id, ct), cancellation);
    public Task<AuthResult<Confirmation>> DeleteAsync(string id, CancellationToken cancellation) =>
        Manage("delete-provider", (h, ct) => h.DeleteAsync(id, ct), cancellation);
}

internal sealed class DomainVerification(IPluginTenant tenant, IOptionsSnapshot<EnterpriseOptions> settings,
    IProviderStore store, IPluginProtection keys, TimeProvider clock, IHttpClientFactory clients)
{
    private const string Purpose = "enterprise.provider.v1";
    internal bool Allowed(Guid user) => settings.Value.CanManage(tenant.Id, user);

    internal static async Task<string[]> ResolveAsync(string host, CancellationToken ct)
    {
        var client = new LookupClient(new LookupClientOptions { UseCache = false, Retries = 1, Timeout = TimeSpan.FromSeconds(4) });
        var reply = await client.QueryAsync(host + ".", QueryType.TXT, cancellationToken: ct);
        return reply.Answers.TxtRecords().Select(record => string.Concat(record.Text)).ToArray();
    }

    private static EnterpriseProvider? Convert(ProviderRegistration p, string generation)
    {
        if (p.Login == null || (p.Token == null) != (p.Keys == null) ||
            p.Token == null && p.ClientSecret != null || p.Token != null && p.SigningCertificatePem != null) return null;
        var oidc = p.Token != null && p.Keys != null ?
            new OidcEndpoints(p.Token, p.Keys, p.ClientSecret) : null;
        return Registry.Validate(new(p.Id, p.Domain, p.Issuer, p.Audience, p.Login, p.Callback, oidc,
            p.SigningCertificatePem, p.Directory, p.AllowRegistration, p.RequireMfa, p.Logout, p.AllowIdpInitiated, generation,
            p.AllowFirstLoginBinding, p.Mapping, p.OidcOptions, p.NameIdFormat, p.SamlOptions));
    }

    internal static IReadOnlyList<EnterpriseProvider> Enabled(EnterpriseOptions options, IPluginTenant tenant,
        IProviderStore? store, IPluginProtection? keys)
    {
        var list = options.ForTenant(tenant.Id, tenant.Slug).ToList();
        if (store == null || keys == null) return list;
        foreach (var row in store.Providers.Where(r => r.Verified))
        {
            if (list.Any(p => p.Id == row.Id) ||
                keys.Open(row.ProtectedSettings, Purpose, tenant.Id.ToString(), row.Id, row.Domain, row.Challenge) is not { } json ||
                JsonSerializer.Deserialize<ProviderRegistration>(json) is not { } input || !options.Approve(tenant.Id, input)) continue;
            if (Convert(input, row.Challenge) is { } provider) list.Add(provider);
        }
        return list;
    }

    private ProviderRegistration? Read(StoredProvider row) =>
        keys.Open(row.ProtectedSettings, Purpose, tenant.Id.ToString(), row.Id, row.Domain, row.Challenge) is { } json
            ? JsonSerializer.Deserialize<ProviderRegistration>(json) : null;

    internal AuthResult<ProviderDetail> Get(string id) =>
        store.Providers.SingleOrDefault(r => r.Id == id) is { } row && Read(row) is { } p
            ? new(200, new(p with { ClientSecret = null, SamlMetadataXml = null }, row.Verified)) : new(404, null);

    internal async Task<AuthResult<DomainProof>> UpdateAsync(string id, ProviderUpdate patch, CancellationToken ct)
    {
        if (store.Providers.SingleOrDefault(r => r.Id == id) is not { } row || Read(row) is not { } p)
            return new(404, null);
        if (p.ClientSecret != null && patch.ClientSecret == null &&
            (patch.Token != null || patch.Issuer != null || patch.Audience != null)) return new(400, null);
        return await RegisterAsync(p with
        {
            Domain = patch.Domain ?? p.Domain, Directory = patch.Directory ?? p.Directory,
            Issuer = patch.Issuer ?? p.Issuer, Audience = patch.Audience ?? p.Audience,
            Login = patch.Login ?? p.Login, Callback = patch.Callback ?? p.Callback,
            Token = patch.Token ?? p.Token, Keys = patch.Keys ?? p.Keys, Logout = patch.Logout ?? p.Logout,
            ClientSecret = patch.ClientSecret ?? p.ClientSecret,
            SigningCertificatePem = patch.SigningCertificatePem ?? p.SigningCertificatePem,
            AllowRegistration = patch.AllowRegistration ?? p.AllowRegistration,
            RequireMfa = patch.RequireMfa ?? p.RequireMfa, AllowIdpInitiated = patch.AllowIdpInitiated ?? p.AllowIdpInitiated,
            AllowFirstLoginBinding = patch.AllowFirstLoginBinding ?? p.AllowFirstLoginBinding,
            Mapping = patch.Mapping ?? p.Mapping, OidcOptions = patch.OidcOptions ?? p.OidcOptions,
            NameIdFormat = patch.NameIdFormat ?? p.NameIdFormat, SamlOptions = patch.SamlOptions ?? p.SamlOptions,
            SamlMetadataXml = patch.SamlMetadataXml
        }, ct);
    }

    internal async Task<AuthResult<DomainProof>> RegisterAsync(ProviderRegistration p, CancellationToken ct)
    {
        var challenge = OpaqueToken.Generate();
        if (p.Id is not { Length: > 0 and <= 43 } || p.Id != p.Id.ToLowerInvariant() ||
            p.Domain is not { Length: > 0 and <= 253 } || !p.Domain.Contains('.') || p.Domain.EndsWith('.') ||
            p.Domain != p.Domain.ToLowerInvariant() || Uri.CheckHostName(p.Domain) != UriHostNameType.Dns ||
            Host(p.Id, p.Domain).Length > 253 ||
            settings.Value.ForTenant(tenant.Id, tenant.Slug).Any(x => x.Id == p.Id)) return new(400, null);
        var previous = store.Providers.SingleOrDefault(x => x.Id == p.Id);
        var limit = settings.Value.ProviderLimit(tenant.Id);
        if (previous == null && store.Providers.Count >= limit) return new(409, null);
        try
        {
            if (p.SamlMetadataXml != null) p = ProviderImport.Metadata(p, p.SamlMetadataXml, clock.GetUtcNow());
            if (p.DiscoverOidc)
            {
                if (!Uri.TryCreate(p.Issuer, UriKind.Absolute, out var issuer) || issuer.Scheme != "https" ||
                    issuer.UserInfo != "" || issuer.Fragment != "" || issuer.Query != "") return new(400, null);
                if (!settings.Value.AllowDiscovery(tenant.Id, issuer)) return new(403, null);
                p = await ProviderImport.DiscoverAsync(p, issuer, clients, ct);
            }
        }
        catch (Exception ex) when (ex is FormatException or InvalidOperationException or JsonException or
            System.Xml.XmlException or ArgumentException) { return new(400, null); }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is HttpRequestException or OperationCanceledException)
        { return new(503, null); }
        if (Convert(p, challenge) is not { } provider) return new(400, null);
        if (!settings.Value.Approve(tenant.Id, p)) return new(403, null);
        if (p.SigningCertificatePem != null)
        {
            try
            {
                foreach (var pem in provider.Certificates)
                {
                    using var certificate = X509Certificate2.CreateFromPem(pem);
                    using var rsa = certificate.GetRSAPublicKey();
                    if (rsa == null || rsa.KeySize < 2048 ||
                        !PemEncoding.TryFind(pem, out var fields) || pem[fields.Location] != pem.Trim() ||
                        pem[fields.Label] != "CERTIFICATE") return new(400, null);
                }
            }
            catch (CryptographicException) { return new(400, null); }
        }
        var deadline = clock.GetUtcNow().AddHours(24);
        var json = JsonSerializer.Serialize(p);
        var encrypted = keys.Seal(json, Purpose, tenant.Id.ToString(), p.Id, p.Domain, challenge);
        return await store.SaveAsync(new(p.Id, p.Domain, encrypted, challenge, deadline, false), previous?.Challenge, limit, ct)
            ? new(201, new(Host(p.Id, p.Domain), challenge, deadline)) : new(409, null);
    }

    private static string Host(string id, string domain) => $"_better-auth-token-{id}.{domain}";

    internal async Task<AuthResult<Confirmation>> VerifyAsync(string id, CancellationToken ct)
    {
        var row = store.Providers.SingleOrDefault(r => r.Id == id);
        if (row == null || row.Verified || row.Deadline <= clock.GetUtcNow()) return new(400, null);
        try
        {
            var records = await settings.Value.ResolveTxt(Host(id, row.Domain), ct);
            if (!records.Contains(row.Challenge, StringComparer.Ordinal) || row.Deadline <= clock.GetUtcNow())
                return new(403, null);
        }
        catch (Exception ex) when (ex is DnsResponseException or TimeoutException) { return new(503, null); }
        return await store.SaveAsync(row with { Verified = true }, row.Challenge, int.MaxValue, ct) ? new(200, new()) : new(409, null);
    }

    internal async Task<AuthResult<Confirmation>> DeleteAsync(string id, CancellationToken ct) =>
        store.Providers.SingleOrDefault(r => r.Id == id) is { } row && await store.DeleteAsync(id, row.Challenge, ct)
            ? new(200, new()) : new(404, null);
}
