namespace Auth.Abstractions.Plugins;

/// <summary>Tenant-scoped second-factor persistence. Save must reject stale versions.</summary>
public interface IFactorStore
{
    /// <summary>Load factor state by owner for management or issuance.</summary>
    Task<FactorState?> FindAsync(Guid userId, CancellationToken cancellation);
    /// <summary>Serialize proof attempts until the enclosing transaction ends.</summary>
    Task<FactorState?> LockChallengeAsync(string hash, CancellationToken cancellation);
    /// <summary>Persist state with pending registration changes. Return false on version conflicts.</summary>
    Task<bool> SaveAsync(FactorState state, CancellationToken cancellation, bool? enrollment = null);
    /// <summary>Invalidate only the failed delivery, preserving a subsequent resend.</summary>
    Task CancelDeliveryAsync(FactorState state, CancellationToken cancellation);
    /// <summary>Invalidate all remembered devices for an account.</summary>
    Task ForgetDevicesAsync(Guid userId, CancellationToken cancellation);
}
