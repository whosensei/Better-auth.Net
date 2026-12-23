namespace Auth.Core.Sessions;

/// <summary>Tenant limits for session renewal and short-lived access tokens.</summary>
public sealed record SessionPolicy
{
    /// <summary>Initial validity and the maximum interval granted by a renewal.</summary>
    public TimeSpan Lifetime { get; init; } = TimeSpan.FromDays(7);

    /// <summary>Hard limit since sign-in, including all renewals.</summary>
    public TimeSpan MaximumLifetime { get; init; } = TimeSpan.FromDays(30);

    /// <summary>Maximum lifetime of a signed access token.</summary>
    public TimeSpan AccessTokenLifetime { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>Automatically extend eligible cookie and session bearer requests.</summary>
    public bool SlidingExpiration { get; init; }

    /// <summary>Minimum time between automatic renewals. Defaults to one day or half the lifetime, whichever is shorter.</summary>
    public TimeSpan? RenewalInterval { get; init; }

    /// <summary>Return a strictly later expiry only when automatic renewal is due.</summary>
    public DateTimeOffset? Slide(DateTimeOffset? created, DateTimeOffset expires, DateTimeOffset now)
    {
        if (!SlidingExpiration || created == null) return null;
        var interval = RenewalInterval ?? TimeSpan.FromTicks(Math.Min(Lifetime.Ticks / 2, TimeSpan.TicksPerDay));
        if (now - created.Value < interval || expires - now > Lifetime - interval) return null;
        var next = Renew(created, expires, now);
        return next > expires ? next : null;
    }

    /// <summary>Checks the policy before it is used.</summary>
    public void Validate()
    {
        if (RenewalInterval is { } interval && (interval <= TimeSpan.Zero || interval >= Lifetime) ||
            Lifetime <= TimeSpan.Zero || MaximumLifetime < Lifetime || AccessTokenLifetime < TimeSpan.FromSeconds(1))
            throw new InvalidOperationException("Invalid session lifetime or access token duration.");
    }

    /// <summary>Renew a live session without extending legacy sessions with unknown creation dates.</summary>
    public DateTimeOffset? Renew(DateTimeOffset? created, DateTimeOffset expires, DateTimeOffset now)
    {
        if (expires <= now)
            return null;
        if (created == null)
            return expires;
        var limit = created.Value.Add(MaximumLifetime);
        if (limit <= now)
            return null;
        var requested = now.Add(Lifetime);
        return requested < limit ? requested : limit;
    }
}
