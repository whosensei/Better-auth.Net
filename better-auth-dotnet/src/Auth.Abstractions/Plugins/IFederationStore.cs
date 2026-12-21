namespace Auth.Abstractions.Plugins;

/// <summary>One-use browser exchanges and stable issuer subject bindings.</summary>
public interface IFederationStore
{
    /// <summary>Record a time-limited browser exchange.</summary>
    Task BeginAsync(string hash, string provider, string nonce, DateTimeOffset now, TimeSpan lifetime, CancellationToken ct);
    /// <summary>Atomically consume and return the expected nonce.</summary>
    Task<string?> ConsumeAsync(string hash, string provider, DateTimeOffset now, CancellationToken ct);
    /// <summary>Find a bound account, requiring an active directory assignment when configured.</summary>
    Task<Guid?> ResolveAsync(string provider, string subject, string? directory, CancellationToken ct);
    /// <summary>Require the verified provider address to match the active directory profile.</summary>
    Task<Guid?> ResolveDirectoryAsync(string directory, string subject, string email, CancellationToken ct);
    /// <summary>Check for an existing subject on this provider before binding a mapped directory user.</summary>
    Task<bool> HasBindingAsync(string provider, Guid owner, CancellationToken ct);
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
