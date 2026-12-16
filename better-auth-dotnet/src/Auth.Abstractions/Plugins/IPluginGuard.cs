namespace Auth.Abstractions.Plugins;

/// <summary>Optional host extension evaluated after tenant binding and rate limits, before plugin work.</summary>
public interface IPluginGuard
{
    /// <summary>Return false to veto an operation. No credentials or request payload are passed.</summary>
    ValueTask<bool> AllowAsync(Guid tenantId, string route, CancellationToken cancellation);
}
