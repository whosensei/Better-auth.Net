namespace Auth.Scim;

internal sealed class ConnectionManagement(IPluginRunner runner) : IScimConnections
{
    private Task<AuthResult<T>> Run<T>(string action, string? id, bool write,
        Func<ConnectionHandler,Guid,CancellationToken,Task<AuthResult<T>>> operation, CancellationToken ct) =>
        runner.RunAsync<ConnectionHandler,T>(new("/scim/connections/" + action, write), async (handler, client, token) =>
        {
            if (client.HasAuthorization || await client.CurrentAsync() is not { } session) return new(401, default);
            if (!session.User.EmailVerified || !handler.Allowed(session.User.Id)) return new(403, default);
            if (id != null && !ConnectionHandler.ValidId(id)) return new(404, default);
            client.Audit.UserId = session.User.Id;
            client.Audit.Action = "scim.connection." + action;
            client.Audit.Details = id;
            return await operation(handler, session.User.Id, token);
        }, ct);

    public Task<AuthResult<ScimReconciliation>> ReconcilePermissionsAsync(Guid? after, CancellationToken cancellation) =>
        Run("reconcile", null, true, (h, _, ct) => h.Store.ReconcilePermissionsAsync(after, ct), cancellation);

    public Task<AuthResult<ScimIssued>> CreateAsync(ScimConnectionCreate request, CancellationToken cancellation) =>
        Run("create", null, true, (h, actor, ct) => h.IssueAsync(request, null, null, actor, ct), cancellation);

    public Task<AuthResult<ScimConnection[]>> ListAsync(CancellationToken cancellation) =>
        Run<ScimConnection[]>("list", null, false, async (h, _, ct) => new(200, await h.Store.ListAsync(ct)), cancellation);

    public Task<AuthResult<ScimConnectionDetail>> GetAsync(string id, CancellationToken cancellation) =>
        Run<ScimConnectionDetail>("get", id, false, async (h, _, ct) =>
            await h.Store.GetAsync(id, ct) is { } detail ? new(200, detail) : new(404, null), cancellation);

    public Task<AuthResult<ScimConnection>> UpdateAsync(string id, ScimConnectionUpdate request, CancellationToken cancellation) =>
        Run<ScimConnection>("rename", id, true, async (h, actor, ct) => ConnectionHandler.ValidName(request.Name)
            ? await h.Store.RenameAsync(id, request.Name, actor, h.Now, ct) : new(400, null), cancellation);

    public Task<AuthResult<ScimIssued>> RotateAsync(string id, ScimRotation request, CancellationToken cancellation) =>
        Run("rotate", id, true, (h, actor, ct) => h.IssueAsync(null, id, request, actor, ct), cancellation);

    public Task<AuthResult<Confirmation>> RevokeAsync(string id, Guid credential, CancellationToken cancellation) =>
        Run("revoke", id, true, (h, actor, ct) => h.Store.RevokeAsync(id, credential, actor, h.Now, ct), cancellation);

    public Task<AuthResult<ScimConnection>> DecommissionAsync(string id, CancellationToken cancellation) =>
        Run("decommission", id, true, (h, actor, ct) => h.Store.DecommissionAsync(id, actor, h.Now, ct), cancellation);

    public Task<AuthResult<ScimConnectionEvent[]>> EventsAsync(string id, long after, CancellationToken cancellation) =>
        Run<ScimConnectionEvent[]>("events", id, false, async (h, _, ct) => after < 0 ? new(400, null) :
            await h.Store.EventsAsync(id, after, ct) is { } events ? new(200, events) : new(404, null), cancellation);
}

internal sealed class ConnectionHandler(IPluginTenant tenant, IOptionsSnapshot<ScimOptions> options,
    IScimConnectionStore store, TimeProvider clock)
{
    internal const string Prefix = "scim_mc_";
    internal IScimConnectionStore Store => store;
    internal DateTimeOffset Now => clock.GetUtcNow();
    internal bool Allowed(Guid actor) => options.Value.CanManage(tenant.Id, actor);
    internal static bool ValidId(string id) => id is { Length: 35 } && id.StartsWith("mc-", StringComparison.Ordinal)
        && Guid.TryParseExact(id.AsSpan(3), "N", out _);
    internal static bool ValidName(string name) => name is { Length: > 0 and <= 128 } &&
        name.Trim() == name && !name.Any(char.IsControl);

    internal static bool ValidScopes(string[] scopes) => scopes is { Length: > 0 and <= 4 } &&
        scopes.Distinct().Count() == scopes.Length && scopes.All(s => s is ScimScopes.UsersRead or
            ScimScopes.UsersWrite or ScimScopes.GroupsRead or ScimScopes.GroupsWrite);

    internal async Task<AuthResult<ScimIssued>> IssueAsync(ScimConnectionCreate? create, string? id,
        ScimRotation? rotation, Guid actor, CancellationToken ct)
    {
        var grant = create?.Grant ?? rotation?.Grant;
        var now = Now;
        if (grant == null || !ValidScopes(grant.Scopes) || grant.Expires <= now) return new(400, null);
        var settings = options.Value;
        var secret = Prefix + OpaqueToken.Generate();
        var digest = OpaqueToken.Hash(secret);
        var credential = new ScimCredential(Guid.NewGuid(), grant.Scopes.ToArray(), now, grant.Expires, null, null);
        AuthResult<ScimConnection> result;
        if (create != null)
        {
            var domain = create.Domain;
            if (create.RequestId == Guid.Empty || !ValidName(create.Name) || domain is not { Length: > 0 and <= 253 } ||
                domain != domain.ToLowerInvariant() || !domain.Contains('.') || domain.EndsWith('.') ||
                Uri.CheckHostName(domain) != UriHostNameType.Dns) return new(400, null);
            if (!settings.ApproveDomain(tenant.Id, domain)) return new(403, null);
            var connection = new ScimConnection("mc-" + Guid.NewGuid().ToString("N"), create.Name, domain, now, null, null);
            result = await store.CreateAsync(connection, create.RequestId, credential, digest, actor, ct);
        }
        else
        {
            if (id == null || await store.DomainAsync(id, ct) is not { } existingDomain) return new(404, null);
            if (!settings.ApproveDomain(tenant.Id, existingDomain)) return new(403, null);
            result = await store.RotateAsync(id, credential, digest, rotation!.Replace, settings.MaxActiveCredentials, actor, ct);
        }
        return result.Value == null ? new(result.StatusCode, null, result.ErrorCode) :
            new(201, new(result.Value, credential, secret));
    }
}
