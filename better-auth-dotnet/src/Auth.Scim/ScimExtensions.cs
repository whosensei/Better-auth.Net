namespace Auth.Scim;

using System.Security.Cryptography;
using System.Text.Json;

/// <summary>Trusted directory, allowed mailbox domain and SHA-256 fingerprint of a random bearer secret.</summary>
public sealed record ScimDirectory(string Id, string Domain, string TokenHash);

/// <summary>Tenant-specific SCIM connections.</summary>
public sealed class ScimOptions
{
    /// <summary>Return enabled directories from trusted host configuration.</summary>
    public Func<Guid,string,IReadOnlyList<ScimDirectory>> ForTenant { get; set; } = (_,_) => [];
}

/// <summary>Register directory provisioning independently of interactive sign-in.</summary>
public static class ScimExtensions
{
    /// <summary>Install the SCIM service and its operation handler.</summary>
    public static IServiceCollection AddScim(this IServiceCollection services, Action<ScimOptions> configure)
    {
        services.Configure(configure);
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

internal sealed class Provisioning(IProvisioningPipeline pipeline, IPluginTenant tenant, IOptionsSnapshot<ScimOptions> options, IDirectoryStore store,
    TimeProvider clock)
{
    private ScimDirectory? Authenticate(string token)
    {
        if (token is not { Length: >= 32 and <= 512 }) return null;
        var hash = Convert.FromHexString(OpaqueToken.Hash(token));
        return options.Value.ForTenant(tenant.Id, tenant.Slug).SingleOrDefault(d => d.Id.Length is > 0 and <= 64 &&
            d.Id == d.Id.Trim() && CryptographicOperations.FixedTimeEquals(hash, Convert.FromHexString(d.TokenHash)));
    }

    internal async Task<AuthResult<JsonElement?>> ExecuteAsync(ScimRequest r, PluginAudit audit, CancellationToken ct)
    {
        if (Authenticate(r.Bearer) is not { } directory) return new(401, null);
        var resource = r.Resource.ToLowerInvariant();
        if (r.Attributes != null && r.ExcludedAttributes != null ||
            (r.Attributes ?? r.ExcludedAttributes)?.Length > 8192) return new(400, null, "invalidValue");
        var groups = resource == "groups";
        if (!groups && resource != "users") return r.Method == "GET" ? ScimJson.Discover(resource, r.Id) : new(405, null);
        if (r.Method is not ("GET" or "POST" or "PUT" or "PATCH" or "DELETE")) return new(405, null);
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
            if (Attributes.Apply(entry, r, groups, directory.Domain) is not { } changed)
                return new(400, null, "invalidValue");
            entry = changed with { Modified = now };
        }
        AuthResult<DirectoryEntry> result;
        if (!groups && r.Method == "POST")
        {
            var input = new ProvisioningRequest(tenant.Id, ProvisioningSource.Scim, entry.UserName!, entry.DisplayName,
                Subject: entry.ExternalId, Directory: directory.Id, Profile: entry.Profile, Active: entry.Active);
            var decision = await pipeline.ResolveAsync(input, ct);
            if (decision.Rejected) return new(403, null);
            if (decision.UserId is Guid owner)
            {
                audit.ResourceId = audit.UserId = owner;
                entry = entry with { Id = owner };
            }
            result = await pipeline.RunAsync<DirectoryEntry>(input, decision.UserId, async name =>
            {
                var candidate = entry with { DisplayName = name };
                var saved = decision.UserId.HasValue
                    ? await store.AdoptAsync(directory.Id, candidate, ct)
                    : await store.SaveAsync(directory.Id, candidate, false, ct);
                return (saved.Value?.Id ?? Guid.Empty, saved);
            }, ct);
        }
        else result = await store.SaveAsync(directory.Id, entry, r.Method == "DELETE", ct);
        return new(result.StatusCode, result.Value == null ? null : ScimJson.Render(result.Value, r));
    }
}
