using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Caching;
using Auth.Redis;
using Auth.SqlServer;
using DotNet.Testcontainers.Builders;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using StackExchange.Redis;

namespace Auth.IntegrationTests;

public partial class SecurityTests
{
    [Fact]
    public async Task WarmCacheObservesProfilePolicyAndRevocationFromSqlOnlyHost()
    {
        await using var redis = new ContainerBuilder("redis:7-alpine").WithPortBinding(6379, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilInternalTcpPortIsAvailable(6379)).Build();
        await redis.StartAsync(Cancel);
        var connection = $"{redis.Hostname}:{redis.GetMappedPublicPort(6379)},asyncTimeout=1000";
        var queries = new Queries();
        await using var cached = fixture.Factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services =>
            {
                services.AddDbContext<AuthDb>(o => o.AddInterceptors(queries));
                services.AddAuthRedis(connection, "warm", new AuthRedisOptions
                    { CacheTenants = true, CacheSessions = true });
            }));
        using var scope = fixture.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        var tenant = new Tenant { Slug = "warm", Active = true, AllowPassword = true, AllowRegistration = true };
        db.Tenants.Add(tenant);
        await db.SaveChangesAsync(Cancel);
        (await db.BindAsync(tenant.Slug, Cancel)).ShouldBeTrue();
        using var sql = fixture.Client(tenant.Slug);
        await Register(sql);
        using var client = cached.CreateClient(new WebApplicationFactoryClientOptions
            { BaseAddress = sql.BaseAddress!, HandleCookies = false });
        client.DefaultRequestHeaders.Add("Cookie", sql.DefaultRequestHeaders.GetValues("Cookie"));

        async Task Warm()
        {
            (await client.GetAsync("/snapshot", Cancel)).EnsureSuccessStatusCode();
            queries.Sessions = queries.Reads = queries.Counters = 0;
            (await client.GetAsync("/snapshot", Cancel)).EnsureSuccessStatusCode();
            queries.Reads.ShouldBe(2);
            queries.Sessions.ShouldBe(1);
            queries.Counters.ShouldBe(0);
        }

        async Task Denied() =>
            (await client.GetAsync("/snapshot", Cancel)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        await Warm();
        using var bearer = cached.CreateClient(new WebApplicationFactoryClientOptions
            { BaseAddress = sql.BaseAddress!, HandleCookies = false });
        var issued = await client.PostAsync("application-tokens/exchange", null, Cancel);
        issued.EnsureSuccessStatusCode();
        var pair = await issued.Content.ReadFromJsonAsync<JsonElement>(Cancel);
        bearer.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            pair.GetProperty("accessToken").GetString());
        (await bearer.GetAsync("/snapshot", Cancel)).EnsureSuccessStatusCode();
        using var other = cached.CreateClient(new WebApplicationFactoryClientOptions
            { BaseAddress = new Uri("https://two.example.test/"), HandleCookies = false });
        other.DefaultRequestHeaders.Add("Cookie", sql.DefaultRequestHeaders.GetValues("Cookie"));
        (await other.GetAsync("/snapshot", Cancel)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        await db.Users.ExecuteUpdateAsync(s => s.SetProperty(u => u.Name, "Updated"), Cancel);
        (await client.GetStringAsync("/account", Cancel)).ShouldContain("Updated");
        await db.Users.ExecuteUpdateAsync(s => s.SetProperty(u => u.SuspendedUntil, fixture.Now.AddDays(1)), Cancel);
        await Denied();
        await db.Users.ExecuteUpdateAsync(s => s.SetProperty(u => u.SuspendedUntil, (DateTimeOffset?)null), Cancel);
        await Warm();

        tenant.RequireMfa = true;
        await db.SaveChangesAsync(Cancel);
        await Denied();
        (await bearer.GetAsync("/snapshot", Cancel)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        tenant.RequireMfa = false;
        await db.SaveChangesAsync(Cancel);
        await Warm();
        tenant.AllowPassword = false;
        await db.SaveChangesAsync(Cancel);
        await Denied();
        tenant.AllowPassword = true;
        tenant.Active = false;
        await db.SaveChangesAsync(Cancel);
        await Denied();
        tenant.Active = true;
        await db.SaveChangesAsync(Cancel);
        await Warm();

        // A change to a provider does not change the tenant row version.
        db.Set<ProviderRow>().Add(new ProviderRow
        {
            TenantId = tenant.Id, Id = "provider", Domain = "example.test",
            Challenge = "pending", ProtectedSettings = "fixture", Deadline = fixture.Now.AddHours(1)
        });
        await db.SaveChangesAsync(Cancel);
        using (var read = cached.Services.CreateScope())
        {
            var bound = read.ServiceProvider.GetRequiredService<AuthDb>();
            (await bound.BindAsync(tenant.Slug, Cancel)).ShouldBeTrue();
            bound.Providers.Count.ShouldBe(1);
        }
        await db.Set<ProviderRow>().ExecuteDeleteAsync(Cancel);
        await Warm();
        var version = await db.Users.Select(u => u.CredentialVersion).SingleAsync(Cancel);
        await db.Users.ExecuteUpdateAsync(s => s.SetProperty(u => u.CredentialVersion, Guid.NewGuid()), Cancel);
        await Denied();
        await db.Users.ExecuteUpdateAsync(s => s.SetProperty(u => u.CredentialVersion, version), Cancel);
        await Warm();
        (await bearer.GetAsync("/snapshot", Cancel)).EnsureSuccessStatusCode();
        (await sql.PostAsync("sign-out", null, Cancel)).EnsureSuccessStatusCode();
        await Denied();
        (await bearer.GetAsync("/snapshot", Cancel)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.GetStringAsync("get-session", Cancel)).ShouldBe("null");
    }

    [Fact]
    public async Task ReadOnlyRedisRejectsSwappedDataAndFallsBackToSqlDuringOutage()
    {
        await using var redis = new ContainerBuilder("redis:7-alpine").WithPortBinding(6379, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilInternalTcpPortIsAvailable(6379)).Build();
        await redis.StartAsync(Cancel);
        var connection = $"{redis.Hostname}:{redis.GetMappedPublicPort(6379)},asyncTimeout=500";
        await using var cached = fixture.Factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddAuthRedis(connection, "fallback",
                new AuthRedisOptions { CacheSessions = true, CacheTenants = true, UseCounters = false })));
        var cache = cached.Services.GetRequiredService<IAuthReadCache>();
        var tenant = Guid.NewGuid();
        await cache.WriteAsync(tenant, "first", "private display name", TimeSpan.FromMinutes(1), Cancel);
        using var inspector = await ConnectionMultiplexer.ConnectAsync(connection);
        var store = inspector.GetDatabase();
        var address = $"fallback:v1:read:{tenant:N}:";
        var value = await store.StringGetAsync(address + "first");
        value.IsNull.ShouldBeFalse();
        value.ToString().ShouldNotContain("private display name");
        await store.StringSetAsync(address + "second", value);
        (await cache.ReadAsync<string>(tenant, "second", Cancel)).ShouldBeNull();
        await store.StringSetAsync(address + "first", "invalid");
        (await cache.ReadAsync<string>(tenant, "first", Cancel)).ShouldBeNull();

        using var client = cached.CreateClient(new WebApplicationFactoryClientOptions
            { BaseAddress = new Uri("https://one.example.test/api/auth/"), HandleCookies = false });
        await Register(client);
        (await client.GetAsync("/snapshot", Cancel)).EnsureSuccessStatusCode();
        await redis.StopAsync(Cancel);
        (await client.GetAsync("/snapshot", Cancel)).EnsureSuccessStatusCode();
        (await client.PostAsync("sign-out", null, Cancel)).EnsureSuccessStatusCode();
        (await client.GetAsync("/snapshot", Cancel)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
