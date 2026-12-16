using Microsoft.Extensions.Options;

namespace Auth.Social;

internal sealed class TenantProviders(IPluginTenant tenant, IOptionsSnapshot<SocialOptions> options) : ISignInPolicy
{
    private readonly Lazy<Provider[]> configured = new(() =>
    {
        var policy = options.Value.ForTenant(tenant.Id, tenant.Slug);
        return new[] { "google", "microsoft" }.Select(name => Provider.Resolve(policy, name)).OfType<Provider>().ToArray();
    });

    private IEnumerable<Provider> Active => configured.Value.Where(provider => tenant.ProviderEnabled(provider.Name));

    internal Provider? Find(string name) => Active.SingleOrDefault(provider => provider.Name == name);
    internal IEnumerable<string> Enabled => Active.Select(provider => provider.Name);
    public IEnumerable<string> ConfiguredNames => configured.Value.Select(provider => provider.Name);
    public bool RequiresMfa(string configurationHash) => Active.Any(p => p.ConfigurationHash == configurationHash && p.Policy.RequireMfa);
    public IEnumerable<string> EnabledHashes => Active.Select(provider => provider.ConfigurationHash);
}
