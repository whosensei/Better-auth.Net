using System.Text.Json;

namespace Auth.Social;

internal sealed class GrantProtection(IPluginProtection keys)
{
    private static string[] Purposes(Provider provider, Guid tenant, string subject, string owner) =>
        ["Auth.Social.Grant.v1", tenant.ToString("N"), provider.Name, provider.ConfigurationHash,
            provider.Scope, subject, owner];

    internal string? Seal(Provider provider, Guid tenant, string subject, string owner, OAuthGrant? grant) =>
        grant == null ? null : keys.Seal(JsonSerializer.Serialize(grant), Purposes(provider, tenant, subject, owner));

    internal OAuthGrant? Open(Provider provider, Guid tenant, string subject, string owner, string? value)
    {
        if (value == null) return null;
        var json = keys.Open(value, Purposes(provider, tenant, subject, owner));
        return json == null ? null : JsonSerializer.Deserialize<OAuthGrant>(json);
    }
}
