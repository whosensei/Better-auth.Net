using System.Collections.Concurrent;
using System.Data.Common;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Http.Json;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.ApiKeys;
using Auth.AspNetCore;
using Auth.Core.Caching;
using Auth.Core.Credentials;
using Auth.Core.Users;
using Auth.Permissions;
using Auth.Redis;
using Auth.SqlServer;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed class RedisFeatureTests(AuthFixture fixture) : IClassFixture<AuthFixture>, IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private readonly IContainer redis = new ContainerBuilder("redis:7-alpine").WithPortBinding(6379, true)
        .WithWaitStrategy(Wait.ForUnixContainer().UntilInternalTcpPortIsAvailable(6379)).Build();
    private WebApplicationFactory<Program> host = null!;
    private readonly Commands commands = new();
    private bool allow = true;

    public async ValueTask InitializeAsync()
    {
        await redis.StartAsync(Ct);
        host = fixture.Factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
        {
            services.AddAuthRedis($"{redis.Hostname}:{redis.GetMappedPublicPort(6379)},asyncTimeout=500", "features",
                new AuthRedisOptions { CacheApiKeys = true, CachePermissions = true, CacheTemporaryState = true, UseCounters = false });
            services.Configure<ApiKeyOptions>(o =>
            {
                o.ForTenant = (_, _) => new(Requests: 100);
                o.Authorize = (_, _, scopes) => allow && scopes.All(p => p == "read");
            });
            services.Configure<TenantSessionOptions>(o => o.LastSeenInterval = TimeSpan.FromMinutes(5));
            services.AddDbContext<AuthDb>(o => o.AddInterceptors(commands));
        }));
    }

    public async ValueTask DisposeAsync()
    {
        if (host != null) await host.DisposeAsync();
        await redis.DisposeAsync();
    }

    private sealed class Commands : DbCommandInterceptor
    {
        internal int KeyReads;
        internal int GrantReads;
        internal int ActivityWrites;
        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(DbCommand command,
            CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken)
        {
            if (command.CommandText.Contains("FROM auth.ApiKeys WITH"))
            {
                Interlocked.Increment(ref KeyReads);
                if (command.CommandText.Contains(".[Permissions]") ||
                    command.Parameters.Cast<DbParameter>().Any(p => p.ParameterName.Contains("Permissions")))
                    Interlocked.Increment(ref GrantReads);
            }
            return ValueTask.FromResult(result);
        }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(DbCommand command,
            CommandEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken)
        {
            if (command.CommandText.Contains("SET [") && command.CommandText.Contains("[LastSeenAt]"))
                Interlocked.Increment(ref ActivityWrites);
            return ValueTask.FromResult(result);
        }
    }

    private async Task<IApiKeyService> OwnerAsync(IServiceScope scope)
    {
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var service = scope.ServiceProvider.GetRequiredService<IPasswordlessService>();
        var email = $"{Guid.NewGuid():N}@example.test";
        await service.SendAsync(new(email), Ct);
        await service.SignInAsync(new(email, fixture.Inbox.Latest("one", email, CredentialPurpose.SignInOtp)), false, Ct);
        return scope.ServiceProvider.GetRequiredService<IApiKeyService>();
    }

    private async Task<int> VerifyAsync(ApiKeyIssued issued, string tenant = "one",
        WebApplicationFactory<Program>? server = null)
    {
        using var scope = (server ?? host).Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant(tenant, IPAddress.Loopback);
        var keys = scope.ServiceProvider.GetRequiredService<IApiKeyService>();
        return (await keys.VerifyAsync(issued.Key, ["read"], Ct)).StatusCode;
    }

    [Fact]
    public async Task WarmKeyChecksLivePermissionsAndRevocationAcrossHosts()
    {
        using var owner = fixture.Factory.Services.CreateScope();
        var keys = await OwnerAsync(owner);
        var issued = (await keys.CreateAsync(new("reports", ["read"]), Ct)).Value!;
        var id = issued.Info.Id;
        (await VerifyAsync(issued)).ShouldBe(200);
        (await VerifyAsync(issued)).ShouldBe(200);
        commands.KeyReads.ShouldBe(2);
        commands.GrantReads.ShouldBe(1);
        (await VerifyAsync(issued, "two")).ShouldBe(401);
        using (var admin = fixture.Factory.Services.CreateScope())
        {
            var db = admin.ServiceProvider.GetRequiredService<AuthDb>();
            (await db.BindAsync("one", Ct)).ShouldBeTrue();
            var user = db.Users.Where(u => u.Id == issued.Info.UserId);
            await user.ExecuteUpdateAsync(s => s.SetProperty(u => u.SuspendedUntil, fixture.Now.AddDays(1)), Ct);
            (await VerifyAsync(issued)).ShouldBe(401);
            await user.ExecuteUpdateAsync(s => s.SetProperty(u => u.SuspendedUntil, (DateTimeOffset?)null), Ct);
        }
        allow = false;
        (await VerifyAsync(issued)).ShouldBe(403);
        allow = true;
        (await keys.UpdateAsync(new(id, Permissions: []), Ct)).IsSuccess.ShouldBeTrue();
        (await VerifyAsync(issued)).ShouldBe(403);
        (await keys.UpdateAsync(new(id, Permissions: ["read"]), Ct)).IsSuccess.ShouldBeTrue();
        (await VerifyAsync(issued)).ShouldBe(200);
        (await keys.UpdateAsync(new(id, Enabled: false), Ct)).IsSuccess.ShouldBeTrue();
        (await VerifyAsync(issued)).ShouldBe(401);
        (await keys.UpdateAsync(new(id, Enabled: true), Ct)).IsSuccess.ShouldBeTrue();
        (await VerifyAsync(issued)).ShouldBe(200);
        (await keys.DeleteAsync(id, Ct)).IsSuccess.ShouldBeTrue();
        (await VerifyAsync(issued)).ShouldBe(401);
        var shortKey = (await keys.CreateAsync(new("short", ["read"], ExpiresIn: 2), Ct)).Value!;
        (await VerifyAsync(shortKey)).ShouldBe(200);
        fixture.Advance(TimeSpan.FromSeconds(2));
        (await VerifyAsync(shortKey)).ShouldBe(401);
    }

    [Fact]
    public async Task WarmKeySerializesQuotaAndFallsBackDuringRedisOutage()
    {
        using var owner = fixture.Factory.Services.CreateScope();
        var keys = await OwnerAsync(owner);
        var issued = (await keys.CreateAsync(new("reports", ["read"], Quota: 2), Ct)).Value!;
        (await VerifyAsync(issued)).ShouldBe(200);
        var results = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => VerifyAsync(issued)));
        results.Count(x => x == 200).ShouldBe(1);
        results.Count(x => x == 401).ShouldBe(5);
        var second = (await keys.CreateAsync(new("backup", ["read"]), Ct)).Value!;
        (await VerifyAsync(second)).ShouldBe(200);
        await redis.StopAsync(Ct);
        (await VerifyAsync(second)).ShouldBe(200);
        (await keys.DeleteAsync(second.Info.Id, Ct)).IsSuccess.ShouldBeTrue();
        (await VerifyAsync(second)).ShouldBe(401);
    }

    [Fact]
    public async Task CompareWarmKeyQueriesAndReportLocalTimings()
    {
        var baseline = new Commands();
        await using var sql = fixture.Factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
        {
            services.Configure<ApiKeyOptions>(o => o.ForTenant = (_, _) => new(Requests: 100));
            services.AddDbContext<AuthDb>(o => o.AddInterceptors(baseline));
        }));
        using var owner = fixture.Factory.Services.CreateScope();
        var keys = await OwnerAsync(owner);
        var plain = (await keys.CreateAsync(new("plain", ["read"]), Ct)).Value!;
        var cached = (await keys.CreateAsync(new("cached", ["read"]), Ct)).Value!;
        const int samples = 20;
        async Task<double> Measure(ApiKeyIssued issued, WebApplicationFactory<Program> server)
        {
            var start = Stopwatch.GetTimestamp();
            (await VerifyAsync(issued, server: server)).ShouldBe(200);
            return Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        }

        await Measure(plain, sql);
        await Measure(cached, host);
        await Measure(cached, host);
        baseline.GrantReads = baseline.KeyReads = commands.GrantReads = commands.KeyReads = 0;
        var direct = new List<double>();
        var shared = new List<double>();
        for (var i = 0; i < samples; i++)
        {
            direct.Add(await Measure(plain, sql));
            shared.Add(await Measure(cached, host));
        }
        baseline.KeyReads.ShouldBe(samples);
        commands.KeyReads.ShouldBe(samples);
        baseline.GrantReads.ShouldBe(samples);
        commands.GrantReads.ShouldBe(0);
        // Local elapsed time is diagnostic only. Never gate CI on network scheduling.
        static double Median(List<double> values) => values.Order().Skip(samples / 2 - 1).Take(2).Average();
        TestContext.Current.TestOutputHelper!.WriteLine(
            $"Warm verification median in ms ({samples} each) SQL {Median(direct):F2}, Redis {Median(shared):F2}");
    }

    private sealed class Unversioned(Grants grants) : IPermissionProvider
    {
        public ValueTask<IReadOnlyCollection<PermissionGrants>> GetGrantsAsync(TenantUser subject, CancellationToken cancellationToken) =>
            grants.GetGrantsAsync(subject, cancellationToken);
    }

    private sealed class Grants : IVersionedPermissionProvider
    {
        internal string Revision = "initial";
        internal int Reads;
        internal bool Granted = true;
        public ValueTask<string> GetGrantVersionAsync(TenantUser subject, CancellationToken cancellationToken) =>
            ValueTask.FromResult(Revision);
        public ValueTask<IReadOnlyCollection<PermissionGrants>> GetGrantsAsync(TenantUser subject, CancellationToken cancellationToken)
        {
            Reads++;
            return ValueTask.FromResult<IReadOnlyCollection<PermissionGrants>>(Granted
                ? [new PermissionGrants(new Dictionary<string, int[]> { ["Reports"] = [1] }, ["alpha"])] : []);
        }
    }

    [Fact]
    public async Task PermissionRevisionsNeverCacheDecisionsOrMixOwnersAndExposeBoundedMetrics()
    {
        var events = new ConcurrentBag<string>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Meter.Name == "Auth.Redis") l.EnableMeasurementEvents(instrument);
        };
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
            events.Add(string.Join("/", tags.ToArray().Select(t => t.Value))));
        listener.SetMeasurementEventCallback<double>((instrument, _, _, _) => events.Add(instrument.Name));
        listener.Start();
        var grants = new Grants();
        var cache = host.Services.GetRequiredService<IAuthReadCache>();
        var evaluator = new PermissionEvaluator(grants, cache: cache);
        var subject = new TenantUser(Guid.NewGuid(), Guid.NewGuid(), UserClassification.Resolve(true, "supplier", ["supplier"])!);
        ValueTask<bool> Check(string owner) => evaluator.AllowsAsync(subject, "Reports", PermissionAction.View,
            new(subject.TenantId, "supplier", owner), Ct);
        (await Check("alpha")).ShouldBeTrue();
        (await Check("beta")).ShouldBeFalse();
        (await Check("alpha")).ShouldBeTrue();
        grants.Reads.ShouldBe(1);
        events.ShouldContain("permissions/read/hit");
        events.ShouldContain("auth.redis.duration");
        grants.Revision = "revoked";
        grants.Granted = false;
        (await Check("alpha")).ShouldBeFalse();
        grants.Reads.ShouldBe(2);
        grants.Revision = "restored";
        grants.Granted = true;
        (await Check("alpha")).ShouldBeTrue();
        grants.Revision = "";
        await Should.ThrowAsync<InvalidOperationException>(() => Check("alpha").AsTask());
        grants.Revision = "restored";
        subject = subject with { TenantId = Guid.NewGuid() };
        grants.Granted = false;
        (await Check("alpha")).ShouldBeFalse();

        evaluator = new PermissionEvaluator(new Unversioned(grants), cache: cache);
        grants.Granted = true;
        (await Check("alpha")).ShouldBeTrue();
        grants.Granted = false;
        (await Check("alpha")).ShouldBeFalse();
    }

    [Fact]
    public async Task CachedChallengesStillRequireAnAtomicSqlDelete()
    {
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Ct)).ShouldBeTrue();
        var social = scope.ServiceProvider.GetRequiredService<ISocialFlowStore>();
        var federation = scope.ServiceProvider.GetRequiredService<IFederationStore>();
        var hash = OpaqueToken.Generate();
        var nonce = OpaqueToken.Generate();
        var flow = new SocialFlowState(db.Current!.Id, hash, "test", "configuration", nonce, fixture.Now.AddMinutes(1));
        await social.AddAsync(flow, Ct);
        (await social.ConsumeAsync(hash, true, Ct)).ShouldBeNull();
        async Task<bool> Consume()
        {
            using var caller = host.Services.CreateScope();
            await caller.ServiceProvider.GetRequiredService<AuthDb>().BindAsync("one", Ct);
            return await caller.ServiceProvider.GetRequiredService<ISocialFlowStore>().ConsumeAsync(hash, false, Ct) != null;
        }
        (await Task.WhenAll(Consume(), Consume())).Count(x => x).ShouldBe(1);
        (await Consume()).ShouldBeFalse();
        await federation.BeginAsync(hash, "issuer", nonce, fixture.Now, TimeSpan.FromMinutes(1), Ct);
        (await federation.ConsumeAsync(hash, "other", fixture.Now, Ct)).ShouldBeNull();
        (await federation.ConsumeAsync(hash, "issuer", fixture.Now, Ct) == nonce).ShouldBeTrue();
        (await federation.ConsumeAsync(hash, "issuer", fixture.Now, Ct)).ShouldBeNull();
        var removed = flow with { StateHash = OpaqueToken.Generate() };
        await social.AddAsync(removed, Ct);
        await social.RemoveAsync(removed.StateHash, Ct);
        (await social.ConsumeAsync(removed.StateHash, false, Ct)).ShouldBeNull();
        var expired = flow with { StateHash = OpaqueToken.Generate() };
        await social.AddAsync(expired, Ct);
        fixture.Advance(TimeSpan.FromMinutes(2));
        (await social.ConsumeAsync(expired.StateHash, false, Ct)).ShouldBeNull();
    }

    [Fact]
    public async Task ActivityIntervalDefersOnlyLastSeenWrites()
    {
        using var client = host.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://one.example.test") });
        (await client.PostAsJsonAsync("/api/auth/sign-up/email",
            new { name = "Activity", email = "activity@example.test", password = "activity-test-password" }, Ct)).EnsureSuccessStatusCode();
        fixture.Advance(TimeSpan.FromMinutes(2));
        (await client.GetAsync("/account", Ct)).EnsureSuccessStatusCode();
        commands.ActivityWrites.ShouldBe(0);
        fixture.Advance(TimeSpan.FromMinutes(3));
        (await client.GetAsync("/account", Ct)).EnsureSuccessStatusCode();
        (await client.GetAsync("/account", Ct)).EnsureSuccessStatusCode();
        commands.ActivityWrites.ShouldBe(1);
        (await client.PostAsync("/api/auth/sign-out", null, Ct)).EnsureSuccessStatusCode();
        (await client.GetAsync("/account", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
