using System.Diagnostics;
using Auth.Core.Security;
using StackExchange.Redis;

namespace Auth.Redis;

internal sealed class RedisCounters(ISecurityStore policy, IDatabase database, string prefix) : ISecurityCounterStore
{
    // Redis owns the clock. Preserve the first reservation's window, replacing it only
    // when the final admitted password attempt starts the lockout.
    private const string Reserve = """
        local key = KEYS[1]
        local count = tonumber(redis.call('HGET', key, 'count') or '0')
        local limit = tonumber(ARGV[1])
        local generation = redis.call('HGET', key, 'generation') or ARGV[4]
        if count >= limit then
            local ttl = redis.call('PTTL', key)
            return {generation, math.max(1, math.ceil(ttl / 1000))}
        end
        count = count + 1
        redis.call('HSET', key, 'count', count, 'generation', generation)
        if count == limit and tonumber(ARGV[3]) > 0 then
            redis.call('PEXPIRE', key, ARGV[3])
        elseif count == 1 then
            redis.call('PEXPIRE', key, ARGV[2])
        end
        return {generation, 0}
        """;

    private const string Clear = """
        if ARGV[1] == '' or redis.call('HGET', KEYS[1], 'generation') == ARGV[1] then
            return redis.call('DEL', KEYS[1])
        end
        return 0
        """;

    private RedisKey Key(string bucket) =>
        $"{prefix}:v1:counter:{policy.Current?.Id.ToString("N") ?? "platform"}:{bucket}";

    public async Task<CounterLease> ReserveAsync(string bucket, int limit, DateTimeOffset now, TimeSpan window,
        TimeSpan block, CancellationToken cancellation)
    {
        var result = (RedisResult[])(await ExecuteAsync(Reserve, bucket,
            [limit, (long)Math.Ceiling(window.TotalMilliseconds), (long)Math.Ceiling(block.TotalMilliseconds),
                Guid.NewGuid().ToString("N")], cancellation))!;
        return new(Guid.ParseExact((string)result[0]!, "N"), (int)result[1]);
    }

    public Task ClearCounterAsync(string bucket, Guid? generation, CancellationToken cancellation) =>
        ExecuteAsync(Clear, bucket, [generation?.ToString("N") ?? ""], cancellation);

    public Task PurgeCountersAsync(DateTimeOffset now, CancellationToken cancellation) => Task.CompletedTask;

    private async Task<RedisResult> ExecuteAsync(string script, string bucket, RedisValue[] values,
        CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var start = Stopwatch.GetTimestamp();
        var result = "error";
        try
        {
            var response = await database.ScriptEvaluateAsync(script, [Key(bucket)], values).WaitAsync(cancellation);
            result = "success";
            return response;
        }
        catch (Exception error) when (error is RedisException or TimeoutException)
        {
            throw new CounterUnavailableException();
        }
        finally
        {
            RedisMetrics.Record("counter", script == Reserve ? "reserve" : "clear", result, start);
        }
    }
}
