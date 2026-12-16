namespace Auth.Enterprise;

internal sealed class EnterpriseService(IPluginRunner runner) : IEnterpriseService
{
    public Task<AuthResult<IReadOnlyList<EnterpriseInfo>>> ListAsync(string? domain, CancellationToken cancellation) =>
        runner.RunAsync<Registry,IReadOnlyList<EnterpriseInfo>>(new("/sso/providers", false), (registry, _, _) =>
            Task.FromResult(new AuthResult<IReadOnlyList<EnterpriseInfo>>(200, registry.List(domain))), cancellation);

    public Task<AuthResult<Uri>> BeginAsync(EnterpriseRequest request, CancellationToken cancellation) =>
        runner.RunAsync<Federation,Uri>(new("/sign-in/sso"), (flow, client, _) =>
            flow.BeginAsync(request.ProviderId, client), cancellation);

    public Task<AuthResult<SignInOutcome>> CompleteAsync(EnterpriseCallback request, CancellationToken cancellation) =>
        runner.RunAsync<Federation,SignInOutcome>(new(request.Saml ? "/sso/saml2/verify" : "/sso/callback", request.Saml),
            (flow, client, _) => flow.CompleteAsync(request, client), cancellation);

    public Task<AuthResult<string>> MetadataAsync(string providerId, CancellationToken cancellation) =>
        runner.RunAsync<Registry,string>(new("/sso/saml2/sp/metadata", false), (registry, _, _) =>
            Task.FromResult(registry.Get(providerId) is { Oidc: null } provider ?
                new AuthResult<string>(200, Saml.Metadata(provider, registry.Certificate(providerId))) : new(404, null)), cancellation);
}

internal sealed record Identity(string Subject, string? Email, string? Name, string? AssertionId = null,
    DateTimeOffset? ValidUntil = null, string? NameFormat = null);

internal sealed class Federation(IPluginTenant tenant, IProvisioningPipeline provisioning, Registry registry, IFederationStore store, IPrimaryAccounts accounts,
    IHttpClientFactory clients, TimeProvider clock, IProviderStore providers, IPluginProtection protection)
{
    private const string Cookie = "__Host-auth-federation";

    internal async Task<AuthResult<Uri>> BeginAsync(string id, IPluginClient client)
    {
        if (registry.Get(id) is not { } p) return new(404, null);
        var verifier = OpaqueToken.Generate();
        var state = OpaqueToken.Generate();
        var nonce = OpaqueToken.Generate();
        var now = clock.GetUtcNow();
        var url = p.Oidc == null ? Saml.Redirect(p, state, nonce, now) : Oidc.Redirect(p, state, nonce, verifier);
        await store.BeginAsync(OpaqueToken.Hash(state + verifier), p.Policy, nonce, now, client.Cancellation);
        client.State.Store(Cookie, verifier, maxAge: TimeSpan.FromMinutes(5));
        client.Audit.Provider = p.Id;
        return new(200, url);
    }

    internal async Task<AuthResult<SignInOutcome>> CompleteAsync(EnterpriseCallback input, IPluginClient client)
    {
        var ct = client.Cancellation;
        if (registry.Get(input.ProviderId) is not { } p || input.Saml != (p.Oidc == null) ||
            input.Response is not { Length: > 0 and <= 262144 }) return new(400, null);
        client.Audit.Provider = p.Id;
        var now = clock.GetUtcNow();
        string? nonce = null;
        var verifier = client.State.Read(Cookie);
        if (!input.Saml || !p.AllowIdpInitiated || !string.IsNullOrEmpty(input.State))
        {
            if (input.State is not { Length: OpaqueToken.Length } || verifier is not { Length: OpaqueToken.Length })
                return new(400, null);
            nonce = await store.ConsumeAsync(OpaqueToken.Hash(input.State + verifier), p.Policy, now, ct);
            if (nonce == null) return new(401, null);
            client.State.Clear(Cookie);
        }
        var identity = input.Saml ? Saml.Read(p, input.Response, nonce, now, registry.Certificate(p.Id)) :
            await Oidc.ExchangeAsync(clients, p, input.Response, nonce!, verifier!, ct);
        if (identity?.AssertionId is string assertion &&
            !await providers.ReserveAsync(OpaqueToken.Hash(p.Issuer + "\n" + assertion), identity.ValidUntil!.Value, now, ct))
            return new(401, null);
        if (identity == null || string.IsNullOrWhiteSpace(identity.Subject) || identity.Subject.Length > 255 || identity.Subject != identity.Subject.Trim() ||
            AccountEmail.Normalize(identity.Email) is not { } email || !email.EndsWith("@" + p.Domain, StringComparison.OrdinalIgnoreCase))
            return new(401, null);
        if (p.AllowFirstLoginBinding && p.Directory == null && input.Saml &&
            identity.NameFormat != "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent") return new(403, null);
        var bound = await store.ResolveAsync(p.Authority, identity.Subject, p.Directory, ct);
        if (bound == null && p.Directory != null) return new(403, null);
        var name = !string.IsNullOrWhiteSpace(identity.Name) && identity.Name.Length <= 200
            ? identity.Name : email.Split('@')[0];
        var request = new ProvisioningRequest(tenant.Id, input.Saml ? ProvisioningSource.Saml : ProvisioningSource.Oidc,
            email, name, p.Id, identity.Subject, p.Issuer, p.Directory, BoundUserId: bound);
        var resolution = await provisioning.ResolveAsync(request, ct);
        if (resolution.Rejected || bound.HasValue && resolution.UserId.HasValue && resolution.UserId != bound)
            return new(403, null);

        var user = await accounts.FindAsync(email, ct);
        if (bound is Guid owner)
        {
            // An existing binding can never be redirected by a resolver or a changed address.
            if (user == null && p.Directory == null && p.AllowFirstLoginBinding)
                user = await accounts.FindByIdAsync(owner, ct);
            if (user == null || user.Id != owner || user.SuspendedUntil > clock.GetUtcNow()) return new(403, null);
            return await StartAsync(user.Id);
        }

        if (resolution.UserId is Guid selected)
        {
            // Explicit host mapping may use a different corporate alias, never another user's address.
            user ??= await accounts.FindByIdAsync(selected, ct);
            if (user == null || user.Id != selected ||
                !user.Email.EndsWith("@" + p.Domain, StringComparison.OrdinalIgnoreCase)) return new(403, null);
        }
        if (user != null)
        {
            if (!p.AllowFirstLoginBinding || user.SuspendedUntil > clock.GetUtcNow() ||
                !await store.CanBindAsync(p.Authority, user.Id, ct)) return new(403, null);
        }
        else if (!p.AllowRegistration || !await accounts.CanRegisterAsync(email, ct)) return new(403, null);

        return await provisioning.RunAsync<SignInOutcome>(request, user?.Id, async displayName =>
        {
            var target = user == null || user.Email == email ? accounts.Verify(email, displayName, user?.Id) : user;
            store.Bind(p.Authority, identity.Subject, target.Id);
            return (target.Id, await StartAsync(target.Id));
        }, ct);

        Task<AuthResult<SignInOutcome>> StartAsync(Guid id)
        {
            if (input.Saml && p.Logout != null)
                SamlLogout.Remember(client, protection, p, id, identity.Subject, identity.NameFormat);
            return client.StartAsync(id, p.Policy, p.RequireMfa);
        }
    }
}
