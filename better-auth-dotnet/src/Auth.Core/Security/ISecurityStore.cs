namespace Auth.Core.Security;

/// <summary>Security overrides for the tenant bound by the host.</summary>
public sealed record TenantSecurity(Guid Id, string Slug, int? RequestLimit, int? SensitiveRequestLimit,
    int? DeliveryLimit, int? RequestWindowSeconds, bool? CheckPwnedPasswords, int? PasswordLifetimeSeconds,
    int FailureLimit, int FailureWindowMinutes, int LockDurationMinutes);

/// <summary>Counter generation and retry delay in seconds. Zero means admitted.</summary>
public sealed record CounterLease(Guid Generation, int RetryAfter);

/// <summary>Atomic rate-limit storage scoped to the current tenant or platform.</summary>
public interface ISecurityStore : ISecurityCounterStore
{
    /// <summary>Read overrides after binding. Null indicates platform scope.</summary>
    TenantSecurity? Current { get; }
}

/// <summary>The configured counter backend could not safely process an operation.</summary>
public sealed class CounterUnavailableException() : Exception("Security counters unavailable.");

/// <summary>Atomic counters bound to the current tenant or the platform.</summary>
public interface ISecurityCounterStore
{
    /// <summary>Reserve one attempt or return the remaining delay.</summary>
    Task<CounterLease> ReserveAsync(string bucket, int limit, DateTimeOffset now,
        TimeSpan window, TimeSpan block, CancellationToken cancellation);
    /// <summary>Clear only the reserved generation, or all generations for an administrative reset.</summary>
    Task ClearCounterAsync(string bucket, Guid? generation, CancellationToken cancellation);
    /// <summary>Remove a bounded batch of expired counters.</summary>
    Task PurgeCountersAsync(DateTimeOffset now, CancellationToken cancellation);
}
