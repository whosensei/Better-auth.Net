using Auth.Core.Security;

namespace Auth.Security;

internal sealed class RequestLimiter(ISecurityCounterStore db, CurrentPolicy settings, TimeProvider clock)
{
    internal async Task<SecurityDenial?> CheckAsync(SecurityRequest request, CancellationToken cancellation)
    {
        // Account for management separately so restrictive tenant limits cannot lock out the operator.
        var management = request.Management;
        var policy = management ? settings.Platform : settings.Value;
        var now = clock.GetUtcNow();
        var address = request.Address?.MapToIPv6().ToString() ?? "unknown";
        var route = request.Route;

        async Task<int> Reserve(string key, int limit) =>
            (await db.ReserveAsync(CounterKey.Hash(management ? "platform:" + key : key), limit, now, policy.RequestWindow,
                TimeSpan.Zero, cancellation)).RetryAfter;

        var retry = await Reserve($"client:{address}", policy.RequestLimit);
        if (retry > 0) return SecurityDenial.Limited(retry);

        if (request.Write)
        {
            retry = await Reserve($"route:{route}:{address}", policy.SensitiveRequestLimit);
            if (retry > 0) return SecurityDenial.Limited(retry);
            var email = request.Recipient;
            if (email != null)
            {
                retry = await Reserve($"delivery:{route}:{email}", policy.DeliveryLimit);
                if (retry > 0) return SecurityDenial.Limited(retry);
            }
        }

        // Bounded, opportunistic cleanup in the current scope only.
        if (Random.Shared.Next(16) == 0) await db.PurgeCountersAsync(now, cancellation);
        return null;
    }
}
