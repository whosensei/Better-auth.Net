using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Auth.Abstractions.Plugins;
using Auth.Core.Caching;
using StackExchange.Redis;

namespace Auth.Redis;

internal sealed class RedisReadCache(IDatabase database, string prefix, IPluginProtection protection,
    AuthRedisOptions options) : IAuthReadCache
{
    public bool CacheApiKeys => options.CacheApiKeys;
    public bool CachePermissions => options.CachePermissions;
    public bool CacheTemporaryState => options.CacheTemporaryState;
    public bool CacheTenants => options.CacheTenants;
    public bool CacheSessions => options.CacheSessions;

    private string Address(Guid tenantId, string key) => $"{prefix}:v1:read:{tenantId:N}:{key}";

    public async Task<T?> ReadAsync<T>(Guid tenantId, string key, CancellationToken cancellation) where T : class
    {
        cancellation.ThrowIfCancellationRequested();
        var address = Address(tenantId, key);
        var start = Stopwatch.GetTimestamp();
        var result = "error";
        try
        {
            var value = await database.StringGetAsync(address).WaitAsync(cancellation);
            if (value.IsNullOrEmpty)
            {
                result = "miss";
                return null;
            }
            var json = protection.Open(value.ToString(), "Auth.Redis.Read", address);
            var data = json == null ? null : JsonSerializer.Deserialize<T>(json);
            result = data == null ? "invalid" : "hit";
            return data;
        }
        catch (Exception error) when (error is RedisException or TimeoutException or JsonException or CryptographicException)
        {
            return null;
        }
        finally
        {
            RedisMetrics.Record(key, "read", result, start);
        }
    }

    public async Task WriteAsync<T>(Guid tenantId, string key, T value, TimeSpan lifetime,
        CancellationToken cancellation) where T : class
    {
        cancellation.ThrowIfCancellationRequested();
        if (lifetime < TimeSpan.FromMilliseconds(1)) return;
        var address = Address(tenantId, key);
        var start = Stopwatch.GetTimestamp();
        var result = "error";
        try
        {
            var sealedValue = protection.Seal(JsonSerializer.Serialize(value), "Auth.Redis.Read", address);
            if (await database.StringSetAsync(address, sealedValue, lifetime).WaitAsync(cancellation))
                result = "stored";
        }
        catch (Exception error) when (error is RedisException or TimeoutException or CryptographicException)
        {
            // SQL has already supplied the result. Counter failures are handled separately.
        }
        finally
        {
            RedisMetrics.Record(key, "write", result, start);
        }
    }
}
