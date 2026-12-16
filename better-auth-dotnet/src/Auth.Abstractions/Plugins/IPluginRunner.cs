namespace Auth.Abstractions.Plugins;

/// <summary>Tenant operation identifier and rate-limit classification.</summary>
public sealed record PluginOperation(string Route, bool Write = true, string? Recipient = null);

/// <summary>Creates a new authorized tenant scope for each call.</summary>
public interface IPluginRunner
{
    /// <summary>Resolve the handler only after origin, tenant and request checks.</summary>
    Task<AuthResult<T>> RunAsync<THandler, T>(PluginOperation operation,
        Func<THandler, IPluginClient, CancellationToken, Task<AuthResult<T>>> execute,
        CancellationToken cancellation) where THandler : class;
}

/// <summary>Operation metadata. Values must never include credentials or proof material.</summary>
public class PluginAudit
{
    /// <summary>Subject account.</summary>
    public Guid? UserId { get; set; }
    /// <summary>Affected resource.</summary>
    public Guid? ResourceId { get; set; }
    /// <summary>Provider identifier.</summary>
    public string? Provider { get; set; }
    /// <summary>Operation name.</summary>
    public string? Action { get; set; }
    /// <summary>Safe event metadata.</summary>
    public string? Details { get; set; }
}

/// <summary>Client state with writes staged until successful operation completion.</summary>
public interface IPluginState
{
    /// <summary>Cancellation for this operation.</summary>
    CancellationToken Cancellation { get; }
    /// <summary>Audit fields for this operation.</summary>
    PluginAudit Audit { get; }
    /// <summary>Read an existing value.</summary>
    string? Read(string key);
    /// <summary>Stage a protected client value.</summary>
    void Store(string key, string value, DateTimeOffset? expires = null, bool strict = false, TimeSpan? maxAge = null);
    /// <summary>Stage removal.</summary>
    void Clear(string key);
}
