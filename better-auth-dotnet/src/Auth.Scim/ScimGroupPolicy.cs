namespace Auth.Scim;

internal sealed class ScimGroupPolicy(IPluginTenant tenant, IOptionsSnapshot<ScimOptions> options) : IScimGroupPolicy
{
    private readonly Lazy<ILookup<(string Directory, Guid GroupId), string>> mappings = new(() =>
        options.Value.GroupRoles(tenant.Id)
            .Where(m => m.GroupId != Guid.Empty && ConnectionHandler.ValidName(m.Role))
            .Distinct().ToLookup(m => (m.Directory, m.GroupId), m => m.Role));

    private readonly Lazy<IReadOnlyList<ScimDirectory>> configured = new(() =>
        options.Value.ForTenant(tenant.Id, tenant.Slug));

    public IReadOnlyList<string> Roles(string directory, Guid groupId, string? managedDomain)
    {
        if (!mappings.Value.Contains((directory, groupId))) return [];
        if (managedDomain != null)
        {
            if (!options.Value.ApproveDomain(tenant.Id, managedDomain)) return [];
        }
        else if (ConnectionHandler.ValidId(directory) || configured.Value.Count(d => d.Id == directory) != 1)
            return [];
        return mappings.Value[(directory, groupId)].ToArray();
    }
}
