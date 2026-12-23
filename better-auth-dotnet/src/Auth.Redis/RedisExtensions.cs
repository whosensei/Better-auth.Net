using Auth.Abstractions.Plugins;
using Auth.Core.Caching;
using Auth.Core.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using StackExchange.Redis;

namespace Auth.Redis;

/// <summary>Choose which authentication data uses Redis.</summary>
public sealed class AuthRedisOptions
{
    /// <summary>Share request, delivery, guest and password counters. Disable to keep SQL counters.</summary>
    public bool UseCounters { get; init; } = true;
    /// <summary>Cache API key permissions subject to a locked SQL version check.</summary>
    public bool CacheApiKeys { get; init; }
    /// <summary>Cache grants from versioned application permission providers.</summary>
    public bool CachePermissions { get; init; }
    /// <summary>Cache short-lived social and federation state with atomic SQL consumption.</summary>
    public bool CacheTemporaryState { get; init; }
    /// <summary>Cache tenant settings by SQL row version.</summary>
    public bool CacheTenants { get; init; }
    /// <summary>Cache the display profile of a session validated against SQL.</summary>
    public bool CacheSessions { get; init; }
}

/// <summary>Optional Redis storage for authentication.</summary>
public static class RedisExtensions
{
    /// <summary>Use a dedicated shared Redis connection for throttling and password lockouts.</summary>
    public static IServiceCollection AddAuthRedis(this IServiceCollection services, string connectionString,
        string keyPrefix = "auth") => services.AddAuthRedis(connectionString, keyPrefix, new AuthRedisOptions());

    /// <summary>Configure counters and optional read caches using one connection per host.</summary>
    public static IServiceCollection AddAuthRedis(this IServiceCollection services, string connectionString,
        string keyPrefix, AuthRedisOptions storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyPrefix);
        var options = ConfigurationOptions.Parse(connectionString);
        options.AbortOnConnectFail = false;
        options.BacklogPolicy = BacklogPolicy.FailFast;
        options.IncludeDetailInExceptions = false;
        services.AddSingleton(_ => new RedisConnection(options));
        if (storage.UseCounters)
            services.Replace(ServiceDescriptor.Scoped<ISecurityCounterStore>(sp => new RedisCounters(
                sp.GetRequiredService<ISecurityStore>(), sp.GetRequiredService<RedisConnection>().Database, keyPrefix)));
        if (storage.CacheTenants || storage.CacheSessions || storage.CacheApiKeys ||
            storage.CachePermissions || storage.CacheTemporaryState)
            services.AddSingleton<IAuthReadCache>(sp => new RedisReadCache(
                sp.GetRequiredService<RedisConnection>().Database, keyPrefix, sp.GetRequiredService<IPluginProtection>(), storage));
        return services;
    }

    private sealed class RedisConnection(ConfigurationOptions options) : IDisposable
    {
        private readonly ConnectionMultiplexer connection = ConnectionMultiplexer.Connect(options);
        internal IDatabase Database => connection.GetDatabase();
        public void Dispose() => connection.Dispose();
    }
}
