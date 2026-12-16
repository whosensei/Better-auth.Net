namespace Auth.Abstractions.Plugins;

/// <summary>Shared provisioning execution for first-party account stores.</summary>
public interface IProvisioningPipeline
{
    /// <summary>Ask the host to resolve an enterprise identity.</summary>
    Task<IdentityResolution> ResolveAsync(ProvisioningRequest input, CancellationToken ct);
    /// <summary>Validate, save and reconcile a new account or an explicitly linked identity atomically.</summary>
    Task<AuthResult<T>> RunAsync<T>(ProvisioningRequest input, Guid? existing,
        Func<string, Task<(Guid UserId, AuthResult<T> Result)>> save, CancellationToken ct);
}
