namespace Auth.ApiKeys;

internal sealed class KeyHandler(IPluginTenant tenant, IApiKeyStore store, TimeProvider clock, IOptionsSnapshot<ApiKeyOptions> options)
{
    private KeyOwners Owners(Guid user, string operation) =>
        new(user, options.Value.ManagedOrganizations(tenant.Id, user, operation).Distinct().ToArray());

    private ApiKeyPolicy? Policy(string id) => Validate(id == "default" ? options.Value.ForTenant(tenant.Id, tenant.Slug)
        : options.Value.Configurations(tenant.Id, tenant.Slug).SingleOrDefault(k => k.Key == id).Value);

    private static ApiKeyPolicy? Validate(ApiKeyPolicy? policy)
    {
        if (policy != null && (policy.RefillAmount.HasValue != policy.RefillSeconds.HasValue ||
            policy.RefillSeconds <= 0 || policy.RefillAmount <= 0 || policy.RefillAmount > policy.MaxQuota ||
            policy.MaxQuota <= 0 || policy.WindowSeconds <= 0 || policy.Requests <= 0 || policy.MaxLifetimeSeconds <= 0))
            throw new InvalidOperationException("Invalid API key limits.");
        return policy;
    }
    private bool Authorized(Guid? id, Guid? org, string config, string[] permissions) => permissions.Length <= 64 &&
        permissions.All(p => !string.IsNullOrWhiteSpace(p) && p.Length <= 128) &&
        (org is Guid organization ? options.Value.OrganizationGrant(tenant.Id, organization, config, permissions)
            : id is Guid user && options.Value.Authorize(tenant.Id, user, permissions));

    internal async Task<AuthResult<ApiKeyIssued>> CreateAsync(Guid id, ApiKeyCreate input, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(input.ConfigId) || input.ConfigId.Length > 64 ||
            Policy(input.ConfigId) is not { } policy || policy.OrganizationOwned != input.OrganizationId.HasValue ||
            input.OrganizationId is Guid org && !Owners(id, "create").Organizations.Contains(org)) return new(403, null);
        var lifetime = input.ExpiresIn ?? policy.MaxLifetimeSeconds;
        var quota = input.Quota ?? policy.MaxQuota;
        var permissions = (input.Permissions ?? []).Distinct(StringComparer.Ordinal).ToArray();
        if (string.IsNullOrWhiteSpace(input.Name) || input.Name.Length > 128 || input.Metadata?.Length > 2048 || lifetime < 1 ||
            lifetime > policy.MaxLifetimeSeconds || quota <= 0 || quota > policy.MaxQuota ||
            policy.Prefix.Length > 24 || policy.Prefix.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('_' or '-')))
            return new(400, null);
        if (!Authorized(id, input.OrganizationId, input.ConfigId, permissions)) return new(403, null);
        var key = policy.Prefix + OpaqueToken.Generate();
        var now = clock.GetUtcNow();
        var info = new ApiKeyInfo(Guid.NewGuid(), policy.OrganizationOwned ? null : id, input.Name.Trim(), key[..(policy.Prefix.Length + 6)],
            true, permissions, now, now.AddSeconds(lifetime), null, quota, input.Metadata, null, input.ConfigId, input.OrganizationId);
        await store.AddAsync(info, OpaqueToken.Hash(key), ct);
        return new(201, new(key, info));
    }

    internal async Task<AuthResult<IReadOnlyList<ApiKeyInfo>>> ListAsync(Guid owner, Guid? organizationId,
        string? configId, CancellationToken ct)
    {
        var owners = Owners(owner, "list");
        if (organizationId is Guid org && !owners.Organizations.Contains(org)) return new(403, null);
        return new(200, await store.ListAsync(owners, organizationId, configId, ct));
    }

    internal async Task<AuthResult<ApiKeyInfo>> GetAsync(Guid owner, Guid id, CancellationToken ct) =>
        await store.GetAsync(Owners(owner, "get"), id, ct) is { } key ? new(200, key) : new(404, null);

    internal async Task<AuthResult<ApiKeyInfo>> UpdateAsync(Guid owner, ApiKeyUpdate input, CancellationToken ct)
    {
        var key = await store.GetAsync(Owners(owner, "update"), input.Id, ct);
        if (key == null) return new(404, null);
        var name = input.Name?.Trim() ?? key.Name;
        if (name.Length is 0 or > 128 || input.Metadata?.Length > 2048) return new(400, null);
        if (!Authorized(key.UserId, key.OrganizationId, key.ConfigId, input.Permissions ?? key.Permissions)) return new(403, null);
        var next = key with { Metadata = input.Metadata ?? key.Metadata, Name = name, Enabled = input.Enabled ?? key.Enabled,
            Permissions = input.Permissions?.Distinct().ToArray() ?? key.Permissions };
        await store.UpdateAsync(next, ct);
        return new(200, next);
    }

    internal async Task<AuthResult<Confirmation>> DeleteAsync(Guid owner, Guid id, CancellationToken ct) =>
        await store.DeleteAsync(Owners(owner, "delete"), id, clock.GetUtcNow(), ct) == 1 ? new(200, new()) : new(404, null);

    internal async Task<AuthResult<int>> CleanAsync(Guid owner, CancellationToken ct) =>
        new(200, await store.DeleteAsync(Owners(owner, "delete"), null, clock.GetUtcNow(), ct));

    internal async Task<AuthResult<ApiKeyPrincipal>> VerifyAsync(string key, string[] required, CancellationToken ct)
    {
        if (required == null || key is not { Length: >= OpaqueToken.Length and <= OpaqueToken.Length + 24 })
            return new(401, null);
        KeyBudget? Resolve(ApiKeyInfo info)
        {
            var policy = Policy(info.ConfigId);
            if (policy == null || policy.OrganizationOwned != info.OrganizationId.HasValue ||
                key[..^OpaqueToken.Length] != policy.Prefix) return null;
            return new(policy.Requests, TimeSpan.FromSeconds(policy.WindowSeconds), policy.RefillSeconds, policy.RefillAmount);
        }
        return await store.ConsumeAsync(OpaqueToken.Hash(key), clock.GetUtcNow(), Resolve,
            info => Authorized(info.UserId, info.OrganizationId, info.ConfigId, info.Permissions) &&
                required.All(p => info.Permissions.Contains(p, StringComparer.Ordinal)), ct);
    }
}
