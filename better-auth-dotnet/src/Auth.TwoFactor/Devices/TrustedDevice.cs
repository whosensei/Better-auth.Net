namespace Auth.TwoFactor;

internal sealed class TrustedDevice(FactorProtection protection, TimeProvider clock, TenantFactorSettings settings)
{
    private const string Cookie = "__Host-auth.trusted_device";

    private string Purpose(PluginUser user) =>
        $"device:{user.CredentialVersion}:{user.DeviceTrustVersion}:{settings.Policy.AllowTotp}:{settings.Policy.AllowEmail}";

    internal bool IsTrusted(IPluginState client, PluginUser user)
    {
        if (settings.Policy.DeviceLifetime == TimeSpan.Zero || client.Read(Cookie) is not { } token)
            return false;

        var payload = protection.Open(user, Purpose(user), token);
        if (!long.TryParse(payload, out var ticks))
            return false;
        var now = clock.GetUtcNow();
        return ticks <= now.UtcTicks && now.UtcTicks - ticks < settings.Policy.DeviceLifetime.Ticks;
    }

    internal void Remember(IPluginState client, PluginUser user)
    {
        var now = clock.GetUtcNow();
        var value = protection.Seal(user, Purpose(user), now.UtcTicks.ToString());
        client.Store(Cookie, value, now.Add(settings.Policy.DeviceLifetime), strict: true);
    }

    internal static void Clear(IPluginState client) =>
        client.Clear(Cookie);
}
