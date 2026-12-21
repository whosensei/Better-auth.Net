using System.Diagnostics.CodeAnalysis;
using System.Net;
using Auth.SqlServer;

namespace Auth.AspNetCore;

internal sealed class OperationContext(string host, string domain, IPAddress? address,
    Func<string, string?> read, Action<string, string?, DateTimeOffset?, bool, TimeSpan?> write) : IPluginState
{
    PluginAudit IPluginState.Audit => Audit;
    internal bool IsWeb { get; init; }
    private AuditSubject? audit;
    internal AuditSubject Audit { get => audit ??= new(); set => audit = value; }
    internal string Host => host;
    internal string Domain => domain;
    internal IPAddress? Address => address;
    internal bool TrustedOrigin { get; init; } = true;
    internal string? CaptchaResponse { get; init; }
    internal string? Authorization { get; init; }
    internal string UserAgent { get; init; } = "";
    internal string Route { get; init; } = "unknown";
    internal bool Write { get; init; }
    public CancellationToken Cancellation { get; set; }
    internal PlatformSession? Administrator { get; set; }

    public string? Read(string key) => read(key);
    internal bool TryRead(string key, [NotNullWhen(true)] out string? value) => (value = read(key)) != null;
    private List<Action>? pending;

    public void Store(string key, string value, DateTimeOffset? expires = null, bool strict = false,
        TimeSpan? maxAge = null) => (pending ??= []).Add(() => write(key, value, expires, strict, maxAge));
    public void Clear(string key) => (pending ??= []).Add(() => write(key, null, null, false, null));

    internal void Publish()
    {
        if (pending == null) return;
        foreach (var apply in pending) apply();
        pending = null;
    }
}
