using Microsoft.EntityFrameworkCore;

namespace Auth.SqlServer;

using Auth.Core.Security;

public sealed partial class AuthDb : ISecurityStore
{
    TenantSecurity? ISecurityStore.Current => Current is { } t
        ? new(t.Id, t.Slug, t.RequestLimit, t.SensitiveRequestLimit, t.DeliveryLimit, t.RequestWindowSeconds,
            t.CheckPwnedPasswords, t.PasswordLifetimeSeconds, t.FailureLimit, t.FailureWindowMinutes, t.LockDurationMinutes)
        : null;

    // Only platform routes have no bound tenant. Keep this namespace disjoint from tenant IDs.
    private string SecurityScope => Current?.Id.ToString("N") ?? "platform";

    async Task<CounterLease> ISecurityCounterStore.ReserveAsync(string bucket, int limit, DateTimeOffset now,
        TimeSpan window, TimeSpan block, CancellationToken cancellation)
    {
        var scope = SecurityScope;
        var expires = now.Add(window);
        var lockOnLimit = block > TimeSpan.Zero;
        var lockedUntil = lockOnLimit ? now.Add(block) : expires;
        await using var transaction = await Database.BeginTransactionAsync(cancellation);
        // Serialize only the counter update, including the first insert. No password work under this lock.
        var result = await Database.SqlQuery<CounterLease>($"""
            DECLARE @scope varchar(40) = {scope}, @bucket varchar(64) = {bucket},
                @now datetimeoffset = {now}, @expiry datetimeoffset, @generation uniqueidentifier,
                @count int, @limit int = {limit}, @retry int = 0;
            SELECT @count = Attempts, @expiry = ExpiresAt, @generation = Generation
              FROM auth.SecurityCounters WITH (UPDLOCK, HOLDLOCK)
              WHERE Scope = @scope AND Bucket = @bucket;
            IF @count IS NULL OR @expiry <= @now
            BEGIN
                SET @generation = NEWID();
                SET @expiry = CASE WHEN @limit = 1 THEN {lockedUntil} ELSE {expires} END;
                IF @count IS NULL
                    INSERT INTO auth.SecurityCounters (Scope,Bucket,Attempts,ExpiresAt,Generation)
                    VALUES (@scope,@bucket,1,@expiry,@generation);
                ELSE
                    UPDATE auth.SecurityCounters SET Attempts = 1, ExpiresAt = @expiry, Generation = @generation
                    WHERE Scope = @scope AND Bucket = @bucket;
            END
            ELSE IF @count >= @limit
                SET @retry = CASE WHEN DATEDIFF_BIG(millisecond, @now, @expiry) < 1 THEN 1
                    ELSE (DATEDIFF_BIG(millisecond, @now, @expiry) + 999) / 1000 END;
            ELSE
                UPDATE auth.SecurityCounters SET Attempts = Attempts + 1,
                    ExpiresAt = CASE WHEN @count + 1 = @limit AND {lockOnLimit} = 1
                                     THEN {lockedUntil} ELSE @expiry END
                WHERE Scope = @scope AND Bucket = @bucket;
            SELECT @generation AS Generation, @retry AS RetryAfter;
            """).ToListAsync(cancellation);
        await transaction.CommitAsync(cancellation);
        return result.Single();
    }

    Task ISecurityCounterStore.ClearCounterAsync(string bucket, Guid? generation, CancellationToken cancellation) =>
        Set<SecurityCounter>().Where(row => row.Scope == SecurityScope && row.Bucket == bucket &&
            (generation == null || row.Generation == generation)).ExecuteDeleteAsync(cancellation);

    Task ISecurityCounterStore.PurgeCountersAsync(DateTimeOffset now, CancellationToken cancellation) =>
        Database.ExecuteSqlInterpolatedAsync($"""
            DELETE TOP (64) FROM auth.SecurityCounters
            WHERE Scope = {SecurityScope} AND ExpiresAt <= {now}
            """, cancellation);
}
