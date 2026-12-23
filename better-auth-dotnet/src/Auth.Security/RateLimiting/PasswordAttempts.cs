using Auth.Core.Security;
using Microsoft.Extensions.Logging;

namespace Auth.Security;

internal sealed class PasswordAttempts(ISecurityCounterStore db, ISecurityStore policyStore, CurrentPolicy settings, TimeProvider clock,
    ILogger<PasswordAttempts> logger)
{
    private Guid? generation;
    private static string Bucket(string email) => CounterKey.Hash("password:" + email.Trim().ToLowerInvariant());

    internal async Task<SecurityDenial?> ReserveAsync(string email, CancellationToken cancellation)
    {
        var policy = settings.Value;
        var lease = await db.ReserveAsync(Bucket(email), policy.FailureLimit, clock.GetUtcNow(),
            policy.FailureWindow, policy.LockDuration, cancellation);
        generation = lease.Generation;
        if (lease.RetryAfter == 0) return null;
        logger.LogWarning("Password check throttled for scope {Scope}", policyStore.Current?.Slug ?? "platform");
        return SecurityDenial.Limited(lease.RetryAfter);
    }

    internal Task ResetAsync(string email, CancellationToken cancellation) =>
        db.ClearCounterAsync(Bucket(email), generation, cancellation);
}
