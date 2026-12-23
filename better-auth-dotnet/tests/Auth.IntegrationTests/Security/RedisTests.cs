using System.Data.Common;
using System.Net;
using Auth.Abstractions;
using Auth.AspNetCore;
using Auth.Core.Security;
using Auth.Redis;
using Auth.SqlServer;
using DotNet.Testcontainers.Builders;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

[Authorize]
[ApiController]
public sealed class SnapshotController : ControllerBase
{
    [HttpGet("/snapshot")]
    public async Task<IActionResult> Read(bool fresh, [FromServices] ISessionService sessions)
    {
        var result = fresh ? await sessions.GetSessionAsync(HttpContext.RequestAborted)
            : await HttpContext.GetRequestSessionAsync();
        return StatusCode(result.StatusCode, result.Value?.Session.Id);
    }
}

public partial class SecurityTests
{
    private sealed class Queries : DbCommandInterceptor
    {
        internal int Sessions;
        internal int Counters;
        internal int Reads;

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(DbCommand command,
            CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken)
        {
            Reads++;
            if (command.CommandText.Contains("FROM [auth].[Sessions]")) Sessions++;
            if (command.CommandText.Contains("auth.SecurityCounters")) Counters++;
            return ValueTask.FromResult(result);
        }
    }

    [Fact]
    public async Task SnapshotAvoidsDuplicateReadsAndRedisReplacesSqlReservations()
    {
        await using var redis = new ContainerBuilder("redis:7-alpine").WithPortBinding(6379, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilInternalTcpPortIsAvailable(6379)).Build();
        await redis.StartAsync(Cancel);
        var connection = $"{redis.Hostname}:{redis.GetMappedPublicPort(6379)},asyncTimeout=1000,connectTimeout=500,connectRetry=1";
        var queries = new Queries();
        WebApplicationFactory<Program> Host(bool enabled) => fixture.Factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services =>
            {
                services.AddDbContext<AuthDb>(o => o.AddInterceptors(queries));
                if (enabled) services.AddAuthRedis(connection);
            }));
        await using var sql = Host(false);
        await using var shared = Host(true);
        var options = new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://one.example.test/api/auth/"), HandleCookies = false
        };
        using var baseline = sql.CreateClient(options);
        using var client = shared.CreateClient(options);
        await Register(baseline);
        client.DefaultRequestHeaders.Add("Cookie", baseline.DefaultRequestHeaders.GetValues("Cookie"));

        async Task<string> Read(HttpClient caller, bool fresh, int sessions, int counters)
        {
            queries.Reads = queries.Sessions = queries.Counters = 0;
            using var response = await caller.GetAsync($"/snapshot?fresh={fresh}", Cancel);
            response.EnsureSuccessStatusCode();
            TestContext.Current.TestOutputHelper!.WriteLine($"Readers {queries.Reads}, sessions {queries.Sessions}, counters {queries.Counters}");
            queries.Sessions.ShouldBe(sessions);
            queries.Counters.ShouldBe(counters);
            return await response.Content.ReadAsStringAsync(Cancel);
        }
        var id = await Read(baseline, true, 2, 1);
        id.ShouldNotBeNullOrEmpty();
        (await Read(baseline, false, 1, 1)).ShouldBe(id);
        (await Read(client, false, 1, 0)).ShouldBe(id);

        for (var i = 0; i < 4; i++)
            (await Login(client, "wrong")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Login(client)).EnsureSuccessStatusCode();
        for (var i = 0; i < 5; i++)
            (await Login(client, "wrong")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Login(client)).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        (await client.GetAsync("options", Cancel)).EnsureSuccessStatusCode();
        queries.Counters.ShouldBe(0);
        await redis.StopAsync(Cancel);
        (await client.GetAsync("/snapshot", Cancel)).StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        await using var cold = Host(true);
        using var offline = cold.CreateClient(options);
        (await offline.GetAsync("options", Cancel)).StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        offline.DefaultRequestHeaders.Add("Origin", options.BaseAddress.GetLeftPart(UriPartial.Authority));
        offline.DefaultRequestHeaders.Add("X-Guest-Access", "1");
        (await offline.PostAsync("guest/start", null, Cancel)).StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        queries.Counters.ShouldBe(0);
        (await baseline.GetAsync("/snapshot", Cancel)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task MultipleHostsShareAtomicWindowsAndOnlyClearMatchingGenerations()
    {
        await using var redis = new ContainerBuilder("redis:7-alpine").WithPortBinding(6379, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilInternalTcpPortIsAvailable(6379)).Build();
        await redis.StartAsync(Cancel);
        var connection = $"{redis.Hostname}:{redis.GetMappedPublicPort(6379)}";
        WebApplicationFactory<Program> Host() => fixture.Factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddAuthRedis(connection, "tests")));
        await using var first = Host();
        await using var second = Host();
        async Task<CounterLease> Reserve(WebApplicationFactory<Program> host, string? tenant, string key = "shared")
        {
            using var scope = host.Services.CreateScope();
            var store = scope.ServiceProvider.GetRequiredService<ISecurityCounterStore>();
            if (tenant != null)
                (await scope.ServiceProvider.GetRequiredService<AuthDb>().BindAsync(tenant, Cancel)).ShouldBeTrue();
            return await store.ReserveAsync(key, 3, fixture.Now, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5), Cancel);
        }
        var leases = await Task.WhenAll(Enumerable.Range(0, 16).Select(i => Reserve(i % 2 == 0 ? first : second, "one")));
        leases.Count(x => x.RetryAfter == 0).ShouldBe(3);
        leases.Max(x => x.RetryAfter).ShouldBeInRange(290, 300);
        leases.Select(x => x.Generation).Distinct().Count().ShouldBe(1);
        (await Reserve(first, "two")).RetryAfter.ShouldBe(0);
        (await Reserve(second, null)).RetryAfter.ShouldBe(0);

        using var scope = first.Services.CreateScope();
        var counters = scope.ServiceProvider.GetRequiredService<ISecurityCounterStore>();
        var old = leases[0].Generation;
        (await scope.ServiceProvider.GetRequiredService<AuthDb>().BindAsync("one", Cancel)).ShouldBeTrue();
        await counters.ClearCounterAsync("shared", old, Cancel);
        var next = await Reserve(second, "one");
        next.Generation.ShouldNotBe(old);
        await counters.ClearCounterAsync("shared", old, Cancel);
        (await Reserve(first, "one")).Generation.ShouldBe(next.Generation);
        await counters.ClearCounterAsync("shared", null, Cancel);
        (await Reserve(first, "one")).Generation.ShouldNotBe(next.Generation);
        Task<CounterLease> Short() => counters.ReserveAsync("short", 1, fixture.Now, TimeSpan.FromSeconds(1),
            TimeSpan.Zero, Cancel);
        (await Short()).RetryAfter.ShouldBe(0);
        (await Short()).RetryAfter.ShouldBe(1);
        await Task.Delay(1100, Cancel);
        (await Short()).RetryAfter.ShouldBe(0);
        await counters.PurgeCountersAsync(fixture.Now, Cancel);
    }
}
