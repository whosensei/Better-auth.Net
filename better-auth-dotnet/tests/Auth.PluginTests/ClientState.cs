using Auth.Abstractions.Plugins;

namespace Auth.PluginTests;

internal sealed class ClientState : IPluginState
{
    private readonly Dictionary<string, string> values = [];
    public CancellationToken Cancellation => TestContext.Current.CancellationToken;
    public PluginAudit Audit { get; } = new();
    public string? Read(string key) => values.GetValueOrDefault(key);
    public void Store(string key, string value, DateTimeOffset? expires = null, bool strict = false,
        TimeSpan? maxAge = null) => values[key] = value;
    public void Clear(string key) => values.Remove(key);
}
