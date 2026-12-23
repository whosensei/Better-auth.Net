using System.Data.Common;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Abstractions;
using Auth.ApiKeys;
using Auth.AspNetCore;
using Auth.Core.Credentials;
using Auth.Core.Users;
using Auth.GuestAccess;
using Auth.Permissions;
using Auth.Redis;
using Auth.Security;
using Auth.SqlServer;
using DotNet.Testcontainers.Builders;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using OtpNet;

namespace Auth.IntegrationTests;

// Opt-in Release benchmark. No request, response, SQL text, identities or credentials are exported.
public sealed class AuthFlowBenchmark(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static string Email() => $"{Guid.NewGuid():N}@example.test";
    private static string Cookie(HttpResponseMessage r) => r.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
    private static Task<JsonElement> Body(HttpResponseMessage r) => r.Content.ReadFromJsonAsync<JsonElement>(Ct);
    private const string Password = "fixture-profile-password";
    private sealed record Sample(string Profile, string Flow, int Round, int Selects, int Mixed,
        int Writes, int Redis, int Hits, double[] Milliseconds);

    private sealed class Commands : DbCommandInterceptor
    {
        internal int Selects, Mixed, Writes, Redis, Hits;
        internal void Reset() => Selects = Mixed = Writes = Redis = Hits = 0;
        private void Count(DbCommand command)
        {
            var text = command.CommandText.AsSpan().TrimStart();
            if (text.StartsWith("SELECT", StringComparison.OrdinalIgnoreCase))
                Interlocked.Increment(ref Selects);
            else if (text.StartsWith("DECLARE", StringComparison.OrdinalIgnoreCase))
                Interlocked.Increment(ref Mixed);
            else Interlocked.Increment(ref Writes);
        }

        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(DbCommand command,
            CommandEventData data, InterceptionResult<DbDataReader> result, CancellationToken ct)
        {
            Count(command);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(DbCommand command,
            CommandEventData data, InterceptionResult<int> result, CancellationToken ct)
        {
            Count(command);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<InterceptionResult<object>> ScalarExecutingAsync(DbCommand command,
            CommandEventData data, InterceptionResult<object> result, CancellationToken ct)
        {
            Count(command);
            return ValueTask.FromResult(result);
        }
    }

    // Model a local Studio-style grant and a second provider with one SQL revision read
    // and 100 action rows. Both evaluate the same protected HTTP route.
    private sealed class Grants(AuthDb db) : IVersionedPermissionProvider
    {
        internal static bool Database;
        public async ValueTask<string> GetGrantVersionAsync(TenantUser user, CancellationToken ct) =>
            Database ? Convert.ToHexString(await db.Users.Where(u => u.Id == user.UserId)
                .Select(u => u.ProfileVersion).SingleAsync(ct)) : "local";

        public async ValueTask<IReadOnlyCollection<PermissionGrants>> GetGrantsAsync(TenantUser user, CancellationToken ct)
        {
            if (!Database) return [new(new Dictionary<string, int[]> { ["Reports"] = [1] })];
            var names = await db.Database.SqlQuery<string>($"""
                SELECT Service AS [Value] FROM dbo.BenchmarkGrants WHERE TenantId={user.TenantId} AND UserId={user.UserId}
                """).ToListAsync(ct);
            return [new(names.ToDictionary(name => name, _ => new[] { 1 }))];
        }
    }

    private sealed class Run(AuthFixture fixture, string profile, string connection, Commands counts,
        List<Sample> samples) : IAsyncDisposable
    {
        private readonly string mfa = Email(), social = Email(), oidc = Email(), otp = Email(), link = Email();
        private readonly WebApplicationFactory<Program> app = fixture.Factory.WithWebHostBuilder(b =>
            b.ConfigureServices(services =>
            {
                services.AddDbContext<AuthDb>(o => o.AddInterceptors(counts));
                services.AddPermissions<Grants>();
                services.Configure<SecurityOptions>(o =>
                {
                    var limits = new SecurityPolicy { RequestLimit = 100000, SensitiveRequestLimit = 100000, DeliveryLimit = 100000 };
                    o.ForTenant = (_, _) => limits;
                    o.Platform = limits;
                });
                services.Configure<GuestAccessOptions>(o => o.StartLimit = o.ReadLimit = 100000);
                services.Configure<ApiKeyOptions>(o => o.ForTenant = (_, _) => new(Requests: 100000));
                if (profile == "activity5")
                    services.Configure<TenantSessionOptions>(o => o.LastSeenInterval = TimeSpan.FromMinutes(5));
                if (profile is not ("sql" or "activity5"))
                    services.AddAuthRedis(connection, "bench:" + profile, new AuthRedisOptions
                    {
                        UseCounters = profile != "tenant-only",
                        CacheTenants = profile is "tenant" or "tenant-only" or "all",
                        CacheSessions = profile is "session" or "all",
                        CacheApiKeys = profile is "keys" or "all",
                        CachePermissions = profile is "grants" or "all",
                        CacheTemporaryState = profile is "state" or "all"
                    });
            }));
        private HttpClient client = null!;
        private string session = "", secret = "", apiKey = "";
        private int round;
        private bool Full => profile is "sql" or "counters" or "tenant" or "all" or "tenant-only";

        private void Record(string flow, params double[] times)
        {
            if (round > 0 && flow.Length != 0)
                samples.Add(new(profile, flow, round, counts.Selects, counts.Mixed, counts.Writes, counts.Redis, counts.Hits, times));
        }

        private async Task<HttpResponseMessage> Send(string flow, string path, object? body = null,
            string? cookie = null, bool post = false, bool denied = false, string? jwt = null)
        {
            using var req = new HttpRequestMessage(post || body != null ? HttpMethod.Post : HttpMethod.Get, path);
            if (body != null) req.Content = JsonContent.Create(body);
            if (cookie != null) req.Headers.Add("Cookie", cookie);
            if (jwt != null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwt);
            if (path.StartsWith("guest/") || path == "/public/countries")
            {
                req.Headers.Add("Origin", "https://one.example.test");
                req.Headers.Add("X-Guest-Access", "1");
            }
            counts.Reset();
            var start = Stopwatch.GetTimestamp();
            var response = await client.SendAsync(req, HttpCompletionOption.ResponseContentRead, Ct);
            var elapsed = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            if (denied ? response.StatusCode != HttpStatusCode.Unauthorized : !response.IsSuccessStatusCode)
                throw new InvalidOperationException($"{profile} {flow} {path.Split('?')[0]} returned {(int)response.StatusCode} in round {round}");
            Record(flow, elapsed);
            return response;
        }

        private async Task VerifyKey()
        {
            using var scope = app.Services.CreateScope();
            var sp = scope.ServiceProvider;
            sp.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
            var service = sp.GetRequiredService<IApiKeyService>();
            counts.Reset();
            var start = Stopwatch.GetTimestamp();
            var result = await service.VerifyAsync(apiKey, ["read"], Ct);
            if (!result.IsSuccess) throw new InvalidOperationException($"Key verification failed {result.StatusCode}");
            Record("api-key", Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        }

        internal async Task Setup()
        {
            client = app.CreateClient(new WebApplicationFactoryClientOptions
                { BaseAddress = new("https://one.example.test/api/auth/"), HandleCookies = false, AllowAutoRedirect = false });
            var email = Email();
            using var signUp = await Send("", "sign-up/email", new { name = "Fixture", email, password = Password });
            session = Cookie(signUp);
            using var scope = app.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
            await db.BindAsync("one", Ct);
            var id = await db.Users.Where(u => u.Email == email).Select(u => u.Id).SingleAsync(Ct);
            await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT dbo.BenchmarkGrants (TenantId,UserId,Service)
                SELECT TOP (100) {db.Current!.Id}, {id}, CASE WHEN ROW_NUMBER() OVER(ORDER BY object_id)=1
                    THEN N'Reports' ELSE CONCAT(N'Service', ROW_NUMBER() OVER(ORDER BY object_id)) END
                FROM sys.all_objects ORDER BY object_id
                """, Ct);
            if (Full || profile == "keys")
            {
                using var owner = app.Services.CreateScope();
                var sp = owner.ServiceProvider;
                sp.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
                var login = sp.GetRequiredService<IPasswordlessService>();
                var address = Email();
                await login.SendAsync(new(address), Ct);
                await login.SignInAsync(new(address, fixture.Inbox.Latest("one", address, CredentialPurpose.SignInOtp)), false, Ct);
                apiKey = (await sp.GetRequiredService<IApiKeyService>().CreateAsync(new("bench", ["read"]), Ct)).Value!.Key;
            }
            if (!Full) return;
            using var enroll = await Send("", "sign-up/email", new { name = "MFA", email = mfa, password = Password });
            using var setupResponse = await Send("", "two-factor/enable", new { currentPassword = Password, method = "totp" }, Cookie(enroll));
            var setup = await Body(setupResponse);
            secret = setup.GetProperty("secret").GetString()!;
            await VerifyTotp(setup, Cookie(enroll));
        }

        private async Task VerifyTotp(JsonElement challenge, string? cookie = null)
        {
            var code = new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(fixture.Now.UtcDateTime);
            using var confirmed = await Send("totp-verify", "two-factor/verify-totp",
                new { challenge = challenge.GetProperty("challenge"), code }, cookie);
            _ = Cookie(confirmed);
        }

        private async Task Social()
        {
            using var start = await Send("oauth-start", "social/start", new { provider = "google" });
            var uri = new Uri((await Body(start)).GetProperty("url").GetString()!);
            var data = QueryHelpers.ParseQuery(uri.Query);
            var code = string.Join("|", data["nonce"].ToString(), data["code_challenge"].ToString(), social, "ok");
            using var done = await Send("oauth-complete", "social/complete",
                new { state = data["state"].ToString(), code }, Cookie(start));
            _ = Cookie(done);

            using var authorize = await Send("oidc-start", "sign-in/sso", new EnterpriseRequest("oidc"));
            var web = QueryHelpers.ParseQuery((await authorize.Content.ReadFromJsonAsync<Uri>(Ct))!.Query);
            var webCode = string.Join("|", web["nonce"].ToString(), web["code_challenge"].ToString(), oidc, "ok");
            using var reply = await Send("oidc-complete",
                $"sso/callback/oidc?state={web["state"]}&code={Uri.EscapeDataString(webCode)}", cookie: Cookie(authorize));
            if ((await reply.Content.ReadFromJsonAsync<SignInOutcome>(Ct))?.User == null)
                throw new InvalidOperationException("Missing OIDC user");
        }

        private async Task GrantsCheck()
        {
            Grants.Database = false;
            using var local = await Send("permission-local", "/suppliers/alpha/reports", cookie: session);
            Grants.Database = true;
            using var database = await Send("permission-sql", "/suppliers/alpha/reports", cookie: session);
            Grants.Database = false;
        }

        private async Task AccountLifecycle()
        {
            var email = Email();
            var credentials = new { name = "Benchmark", email, password = Password };
            using var first = await Send("sign-up", "sign-up/email", credentials);
            using var delivery = await Send("email-send", "send-verification-email", new { email });
            using var verified = await Send("email-confirm", "verify-email",
                new { token = fixture.Inbox.Latest("one", email, CredentialPurpose.VerifyEmail) });
            using var rejected = await Send("wrong-password", "sign-in/email", new { email, password = "fixture-invalid" }, denied: true);
            using var login = await Send("sign-in", "sign-in/email", credentials);
            var fresh = Cookie(login);
            using var cold = await Send("first-profile", "/snapshot", cookie: fresh);
            var id = await cold.Content.ReadFromJsonAsync<Guid>(Ct);
            using var issued = await Send("key-create", "api-key/create", new { name = "reports", permissions = new[] { "read" } }, fresh);
            var keyId = (await Body(issued)).GetProperty("info").GetProperty("id").GetGuid();
            using var listed = await Send("key-list", "api-key/list", cookie: fresh);
            using var deleted = await Send("key-delete", "api-key/delete", new { id = keyId }, fresh);
            using var revoke = await Send("revoke", "revoke-session", new { sessionId = id }, Cookie(first));
            using var invalid = await Send("revoked-cookie", "/account", cookie: fresh, denied: true);
            using var logout = await Send("sign-out", "sign-out", cookie: Cookie(first), post: true);
            using var another = await Send("", "sign-in/email", credentials);
            using var change = await Send("change-password", "change-password",
                new { currentPassword = Password, newPassword = "rotated-fixture-password" }, Cookie(another));
            using var reset = await Send("reset-request", "request-password-reset", new { email });
            using var changed = await Send("reset-complete", "reset-password", new
                { token = fixture.Inbox.Latest("one", email, CredentialPurpose.ResetPassword), newPassword = "changed-fixture-password" });
        }

        internal async Task Iterate(int index)
        {
            round = index;
            if (Full || profile == "session")
            {
                using var preload = await Send("", "/account", cookie: session);
                using var account = await Send("cookie", "/account", cookie: session);
                using var snapshot = await Send("profile", "/snapshot", cookie: session);
                using var current = await Send("get-session", "get-session", cookie: session);
                using var list = await Send("sessions", "list-sessions", cookie: session);
                using var renew = await Send("renew", "refresh-session", cookie: session, post: true);
                using var tokensResponse = await Send("exchange", "application-tokens/exchange", cookie: session, post: true);
                var tokens = await Body(tokensResponse);
                using var bearer = await Send("jwt", "/account", jwt: tokens.GetProperty("accessToken").GetString());
                using var rotation = await Send("rotate", "application-tokens/refresh",
                    new { refreshToken = tokens.GetProperty("refreshToken") });
            }
            if (Full || profile == "keys") await VerifyKey();
            if (profile == "grants")
            {
                using var preload = await Send("", "/account", cookie: session);
            }
            if (Full || profile == "grants") await GrantsCheck();
            if (Full || profile == "state") await Social();
            if (!Full) return;
            using var options = await Send("options", "options");
            using var anonymous = await Send("anonymous", "get-session");
            using var guest = await Send("guest-start", "guest/start", post: true);
            using var lookup = await Send("guest-read", "/public/countries", cookie: Cookie(guest));
            using var end = await Send("guest-end", "guest/end", cookie: Cookie(guest), post: true);
            using var send = await Send("otp-send", "email-otp/send-verification-otp", new { email = otp });
            using var otpLogin = await Send("otp-login", "sign-in/email-otp",
                new { email = otp, code = fixture.Inbox.Latest("one", otp, CredentialPurpose.SignInOtp) });
            _ = Cookie(otpLogin);
            using var magic = await Send("link-send", "sign-in/magic-link", new { email = link });
            using var magicLogin = await Send("link-login", "magic-link/verify",
                new { email = link, code = fixture.Inbox.Latest("one", link, CredentialPurpose.MagicLink) });
            _ = Cookie(magicLogin);
            using var challengeResponse = await Send("mfa-login", "sign-in/email", new { email = mfa, password = Password });
            var challenge = await Body(challengeResponse);
            await VerifyTotp(challenge);
            await AccountLifecycle();
            using var admin = await Send("admin-login", "https://admin.example.test/api/platform/sign-in/email",
                new { email = "owner@example.test", password = "platform-test-password" });
        }

        internal async Task Burst(int index, string path)
        {
            round = index;
            counts.Reset();
            async Task<double> Request()
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, path);
                request.Headers.Add("Cookie", session);
                var start = Stopwatch.GetTimestamp();
                using var response = await client.SendAsync(request, Ct);
                response.EnsureSuccessStatusCode();
                return Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            }
            var times = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Request()));
            Record(path == "/snapshot" ? "profile-x8" : "cookie-x8", times);
        }

        internal async Task Activity(int index)
        {
            round = index;
            using var account = await Send("activity", "/account", cookie: session);
        }

        public async ValueTask DisposeAsync()
        {
            client?.Dispose();
            await app.DisposeAsync();
        }
    }

    [Fact]
    public async Task Compare()
    {
        var output = Environment.GetEnvironmentVariable("AUTH_BENCHMARK_OUTPUT") ?? throw new InvalidOperationException("Set AUTH_BENCHMARK_OUTPUT");
        var size = int.Parse(Environment.GetEnvironmentVariable("AUTH_BENCHMARK_ROUNDS") ?? "40");
        if (size < 1) throw new InvalidOperationException("Use positive rounds.");
        await using var redis = new ContainerBuilder("redis:7-alpine").WithPortBinding(6379, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilInternalTcpPortIsAvailable(6379)).Build();
        await redis.StartAsync(Ct);
        var address = $"{redis.Hostname}:{redis.GetMappedPublicPort(6379)}";
        using (var setup = fixture.Factory.Services.CreateScope())
        {
            var db = setup.ServiceProvider.GetRequiredService<AuthDb>();
            await db.Database.ExecuteSqlRawAsync("""
                CREATE TABLE dbo.BenchmarkGrants(TenantId uniqueidentifier, UserId uniqueidentifier, Service nvarchar(64),
                    PRIMARY KEY (TenantId, UserId, Service))
                """, Ct);
        }
        var counts = new Commands();
        using var meter = new MeterListener();
        meter.InstrumentPublished = (instrument, l) =>
        {
            if (instrument.Meter.Name == "Auth.Redis" && instrument.Name == "auth.redis.operations")
                l.EnableMeasurementEvents(instrument);
        };
        meter.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            Interlocked.Increment(ref counts.Redis);
            foreach (var tag in tags)
                if (tag.Key == "result" && Equals(tag.Value, "hit")) Interlocked.Increment(ref counts.Hits);
        });
        meter.Start();
        var samples = new List<Sample>();
        string[] names = ["sql", "counters", "tenant", "all", "session", "tenant-only", "keys", "grants", "state", "activity5"];
        var runs = names.Select(n => new Run(fixture, n, address, counts, samples)).ToArray();
        var random = new Random(814);
        try
        {
            foreach (var run in runs) await run.Setup();
            var active = runs[..^1];
            for (var i = -2; i <= size; i++)
            {
                fixture.Advance(TimeSpan.FromSeconds(31));
                random.Shuffle(active);
                foreach (var run in active) await run.Iterate(i);
                if (i % 5 == 0) TestContext.Current.TestOutputHelper!.WriteLine($"Round {i}");
            }
            var burst = runs[..6];
            for (var i = -2; i <= size / 2 + 1; i++)
            {
                random.Shuffle(burst);
                foreach (var run in burst)
                {
                    await run.Burst(i, "/account");
                    await run.Burst(i, "/snapshot");
                }
            }
            for (var i = 0; i <= 20; i++)
            {
                fixture.Advance(TimeSpan.FromMinutes(i == 0 ? 5 : 1));
                await runs[0].Activity(i);
                await runs[^1].Activity(i);
            }
            await File.WriteAllTextAsync(output, JsonSerializer.Serialize(samples), Ct);
        }
        finally
        {
            foreach (var run in runs) await run.DisposeAsync();
        }
    }
}
