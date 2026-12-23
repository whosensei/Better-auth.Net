using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace Auth.Redis;

internal static class RedisMetrics
{
    private static readonly Meter Meter = new("Auth.Redis");
    private static readonly Counter<long> Operations = Meter.CreateCounter<long>("auth.redis.operations");
    private static readonly Histogram<double> Duration = Meter.CreateHistogram<double>("auth.redis.duration", "ms");

    internal static void Record(string key, string operation, string result, long start)
    {
        if (!Operations.Enabled && !Duration.Enabled) return;
        // Only fixed categories are exported. Never use caller-supplied keys as metric labels.
        var area = key.Split(':', 2)[0] switch
        {
            "api-key" => "api-key", "permissions" => "permissions", "session" => "session",
            "tenant" => "tenant", "social" => "social", "federation" => "federation",
            "counter" => "counter", _ => "other"
        };
        var tags = new TagList { { "area", area }, { "operation", operation }, { "result", result } };
        Operations.Add(1, tags);
        Duration.Record(Stopwatch.GetElapsedTime(start).TotalMilliseconds, tags);
    }
}
