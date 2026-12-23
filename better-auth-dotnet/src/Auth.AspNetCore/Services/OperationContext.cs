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
    internal bool HasAuthorization { get; init; }
    internal string? Authorization { get; set; }
    internal SessionCredentials Credentials { get; init; } = new();
    internal SessionBearer? Bearer { get; set; }
    internal string? SessionToken { get; set; }
    internal Action<string?>? PublishBearer { get; init; }
    internal void OnCommit(Action apply) => (pending ??= []).Add(apply);
    internal string UserAgent { get; init; } = "";
    internal string Route { get; init; } = "unknown";
    internal bool Write { get; init; }
    public CancellationToken Cancellation { get; set; }
    internal Session? ValidatedSession { get; set; }
    internal PlatformSession? Administrator { get; set; }

    internal string? IncomingCookie(string key) => read(key);
    public string? Read(string key)
    {
        if (Bearer == null) return read(key);
        if (key == Bearer.CookieName) return SessionToken == null ? null : Bearer.Sign(SessionToken);
        return key == SessionCookie.Name ? null : read(key);
    }
    internal bool TryRead(string key, [NotNullWhen(true)] out string? value) => (value = read(key)) != null;
    private List<Action>? pending;
    internal bool HasPendingChanges => pending != null;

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
