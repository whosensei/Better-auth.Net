namespace Auth.Abstractions.Plugins;

/// <summary>One-use browser exchanges and stable issuer subject bindings.</summary>
public interface IFederationStore
{
    /// <summary>Record a short-lived browser exchange.</summary>
    Task BeginAsync(string hash, string provider, string nonce, DateTimeOffset now, CancellationToken ct);
    /// <summary>Atomically consume and return the expected nonce.</summary>
    Task<string?> ConsumeAsync(string hash, string provider, DateTimeOffset now, CancellationToken ct);
    /// <summary>Find a bound account, requiring an active directory assignment when configured.</summary>
    Task<Guid?> ResolveAsync(string provider, string subject, string? directory, CancellationToken ct);
    /// <summary>Check admin provenance and exclude directory accounts and previously linked users.</summary>
    Task<bool> CanBindAsync(string provider, Guid owner, CancellationToken ct) => Task.FromResult(false);
    /// <summary>Stage a subject binding with session creation.</summary>
    void Bind(string provider, string subject, Guid owner);
}

/// <summary>Tenant policy for administrator provisioning without a password.</summary>
public interface IEnterpriseProvisioningPolicy
{
    /// <summary>Trusted domains eligible for first-login binding in the current tenant.</summary>
    IEnumerable<string> FirstLoginDomains { get; }
}
