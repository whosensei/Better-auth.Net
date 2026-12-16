namespace Auth.TwoFactor;

internal sealed class FactorProtection(IPluginProtection keys)
{
    private static string[] Purposes(PluginUser user, string purpose) =>
        ["Auth.TwoFactor.v1", user.TenantId.ToString(), user.Id.ToString(), purpose];

    internal string Seal(PluginUser user, string purpose, string value) =>
        keys.Seal(value, Purposes(user, purpose));

    internal string? Open(PluginUser user, string purpose, string value) =>
        keys.Open(value, Purposes(user, purpose));
}
