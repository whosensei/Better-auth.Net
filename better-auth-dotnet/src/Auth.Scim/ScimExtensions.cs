namespace Auth.Scim;

using System.Text.Json;

/// <summary>Trusted directory, allowed mailbox domain and SHA-256 fingerprint of a random bearer secret.</summary>
public sealed record ScimDirectory(string Id, string Domain, string? TokenHash = null,
    bool ManageLinkedProfile = false, bool PurgeCreatedAccount = false, ScimBearer[]? Credentials = null)
{
    /// <inheritdoc/>
    public override string ToString() => Id;
}

/// <summary>Host-configured bearer fingerprint with explicit scopes and optional expiry.</summary>
public sealed record ScimBearer(string TokenHash, string[] Scopes, DateTimeOffset? Expires = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(ScimBearer);
}

/// <summary>Verified OAuth access for a host-configured directory in this tenant.</summary>
public sealed record ScimOAuthPrincipal(Guid TenantId, string Directory, string[] Scopes, DateTimeOffset Expires);

/// <summary>Tenant-specific SCIM connections.</summary>
public sealed class ScimOptions
{
    /// <summary>Maximum UTF-8 bytes per PATCH document.</summary>
    public int MaxPatchDocumentBytes { get; set; } = 1_048_576;
    /// <summary>Maximum operations per User or Group PATCH.</summary>
    public int MaxPatchOperations { get; set; } = 2000;
    /// <summary>Maximum aggregate attribute and list targets per PATCH.</summary>
    public int MaxPatchTargets { get; set; } = 4000;
    /// <summary>Maximum length of an explicit path or pathless attribute name.</summary>
    public int MaxPatchPathLength { get; set; } = 1024;
    /// <summary>Allowlist application roles by tenant, directory and immutable local SCIM group ID.</summary>
    public Func<Guid,IReadOnlyList<ScimGroupRole>> GroupRoles { get; set; } = _ => [];
    /// <summary>Grant tenant-wide catalog administration to an explicitly authorized user.</summary>
    public Func<Guid,Guid,bool> CanManage { get; set; } = (_, _) => false;
    /// <summary>Approve the exact managed mailbox domain during issuance and authentication.</summary>
    public Func<Guid,string,bool> ApproveDomain { get; set; } = (_, _) => false;
    /// <summary>Maximum simultaneous unexpired managed credentials per connection.</summary>
    public int MaxActiveCredentials { get; set; } = 2;
    /// <summary>Validate an OAuth bearer including issuer, audience and revocation. Return null on rejection.</summary>
    public Func<Guid,string,CancellationToken,Task<ScimOAuthPrincipal?>>? VerifyOAuth { get; set; }
    /// <summary>Return enabled directories from trusted host configuration.</summary>
    public Func<Guid,string,IReadOnlyList<ScimDirectory>> ForTenant { get; set; } = (_,_) => [];
}

/// <summary>Register directory provisioning independently of interactive sign-in.</summary>
public static class ScimExtensions
{
    /// <summary>Install the SCIM service and its operation handler.</summary>
    public static IServiceCollection AddScim(this IServiceCollection services, Action<ScimOptions> configure)
    {
        services.AddOptions<ScimOptions>().Configure(configure)
            .Validate(o => o.MaxActiveCredentials is >= 1 and <= 32, "Invalid SCIM active credential limit.")
            .Validate(o => o.MaxPatchDocumentBytes > 0 && o.MaxPatchOperations > 0 && o.MaxPatchTargets > 0 && o.MaxPatchPathLength > 0,
                "SCIM PATCH limits must be positive.")
            .ValidateOnStart();
        services.AddScoped<IScimGroupPolicy, ScimGroupPolicy>();
        services.AddScoped<IScimConnections, ConnectionManagement>();
        services.AddScoped<ConnectionHandler>();
        services.AddScoped<ScimAuthentication>();
        services.AddScoped<IScimService, ScimService>();
        services.AddScoped<Provisioning>();
        return services;
    }
}

internal sealed class ScimService(IPluginRunner runner) : IScimService
{
    public Task<AuthResult<JsonElement?>> ExecuteAsync(ScimRequest request, CancellationToken cancellation) =>
        runner.RunAsync<Provisioning,JsonElement?>(new("/scim/v2", request.Method != "GET"),
            (handler, client, ct) => handler.ExecuteAsync(request, client.Audit, ct), cancellation);
}

internal sealed class Provisioning(IProvisioningPipeline pipeline, IPluginTenant tenant, ScimAuthentication authentication,
    IDirectoryStore store, TimeProvider clock, IOptionsSnapshot<ScimOptions> options)
{
    internal async Task<AuthResult<JsonElement?>> ExecuteAsync(ScimRequest r, PluginAudit audit, CancellationToken ct)
    {
        var access = await authentication.ResolveAsync(r, ct);
        if (access.Value is not { } grant) return new(access.StatusCode, null);
        var directory = grant.Directory;
        var resource = r.Resource.ToLowerInvariant();
        if (r.Attributes != null && r.ExcludedAttributes != null ||
            (r.Attributes ?? r.ExcludedAttributes)?.Length > 8192) return new(400, null, "invalidValue");
        var groups = resource == "groups";
        if (!groups && resource != "users") return r.Method == "GET" ? ScimJson.Discover(resource, r.Id) : new(404, null);
        if (r.Method is not ("GET" or "POST" or "PUT" or "PATCH" or "DELETE")) return new(405, null);
        if (r.Method is "POST" or "PUT" or "PATCH")
        {
            var limit = r.Method == "PATCH" ? options.Value.MaxPatchDocumentBytes : 1_048_576;
            if (r.ReadDocument != null)
            {
                var document = await r.ReadDocument(limit, ct);
                if (!document.IsSuccess) return document;
                r = r with { Body = document.Value };
            }
            if (r.Method == "PATCH" && r.Body is { ValueKind: not JsonValueKind.Undefined } body &&
                System.Text.Encoding.UTF8.GetByteCount(body.GetRawText()) > limit) return new(413, null);
        }
        audit.Action = $"scim.{resource}.{r.Method.ToLowerInvariant()}";
        audit.Details = directory.Id;
        if (r.Method == "GET" && r.Id == null)
        {
            if (Attributes.Query(r, groups) is not { } query) return new(400, null, "invalidFilter");
            var page = await store.ListAsync(directory.Id, query, ct);
            return ScimJson.List(page.Rows.Select(e => ScimJson.Render(e, r)), page.Total, r.StartIndex);
        }
        var now = clock.GetUtcNow();
        DirectoryEntry entry;
        if (r.Method == "POST" && r.Id == null)
            entry = new(Guid.NewGuid(), null, "", null, true, [], now, now);
        else
        {
            if (r.Method == "POST" || !Guid.TryParse(r.Id, out var id) ||
                await store.FindAsync(directory.Id, groups, id, ct) is not { } found) return new(404, null);
            entry = found;
            if (r.IfMatch != null && r.IfMatch != "*" && r.IfMatch != entry.Version) return new(412, null);
        }
        audit.ResourceId = entry.Id;
        if (!groups) audit.UserId = entry.Id;
        if (r.Method == "GET") return new(200, ScimJson.Render(entry, r));
        if (r.Method != "DELETE")
        {
            if (Attributes.Apply(entry, r, groups, directory.Domain, options.Value, out var error) is not { } changed)
                return new(400, null, error);
            if (ReferenceEquals(changed, entry)) return new(200, ScimJson.Render(entry, r));
            entry = changed with { Modified = now };
        }
        var write = new DirectoryWrite(Delete: r.Method == "DELETE", ManageLinkedProfile: directory.ManageLinkedProfile,
            PurgeCreatedAccount: directory.PurgeCreatedAccount, ManagedCredential: grant.Credential);
        AuthResult<DirectoryEntry> result;
        if (!groups && r.Method == "POST")
        {
            var prior = entry.ExternalId == null ? null : await store.FindSourceAsync(directory.Id, entry.ExternalId, ct);
            if (prior is { Active: true }) return new(409, null, "uniqueness");
            var input = new ProvisioningRequest(tenant.Id, ProvisioningSource.Scim, entry.UserName!, entry.DisplayName,
                Subject: entry.ExternalId, Directory: directory.Id, Profile: entry.Profile, BoundUserId: prior?.Id, Active: entry.Active);
            var decision = await pipeline.ResolveAsync(input, ct);
            if (decision.Rejected || prior != null && decision.UserId.HasValue && decision.UserId != prior.Id)
                return new(403, null);
            if (prior != null)
            {
                audit.ResourceId = audit.UserId = prior.Id;
                entry = entry with { Id = prior.Id, Version = prior.Version, Created = prior.Created };
                result = await store.SaveAsync(directory.Id, entry, write with { Reprovision = true }, ct);
                return Render(result);
            }
            if (decision.UserId is Guid owner)
            {
                audit.ResourceId = audit.UserId = owner;
                entry = entry with { Id = owner };
            }
            result = await pipeline.RunAsync<DirectoryEntry>(input, decision.UserId, async name =>
            {
                var candidate = entry with { DisplayName = name };
                var saved = await store.SaveAsync(directory.Id, candidate, write with { Adopt = decision.UserId.HasValue }, ct);
                return (saved.Value?.Id ?? Guid.Empty, saved);
            }, ct);
        }
        else result = await store.SaveAsync(directory.Id, entry with { Modified = now }, write, ct);
        return Render(result);

        AuthResult<JsonElement?> Render(AuthResult<DirectoryEntry> saved) =>
            new(saved.StatusCode, saved.Value == null ? null : ScimJson.Render(saved.Value, r),
                saved.ErrorCode ?? saved.StatusCode switch { 400 => "invalidValue", 409 => "uniqueness", _ => null });
    }
}
