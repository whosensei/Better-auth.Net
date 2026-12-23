using System.Data.Common;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.AspNetCore;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using OtpNet;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed class SessionBearerTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private const string Header = "set-auth-token";
    private const string Password = "fixture-session-password";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private WebApplicationFactory<Program> Host(Action<SessionBearerOptions>? configure = null,
        byte[]? key = null, IUserProvisioningHooks? hooks = null) =>
        fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
        {
            services.AddAuthBearer(key ?? RandomNumberGenerator.GetBytes(32), configure);
            if (hooks != null) services.AddSingleton(hooks);
        }));

    private static HttpClient Client(WebApplicationFactory<Program> host, string? token = null,
        string? cookie = null, string slug = "one", string prefix = "Bearer ")
    {
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri($"https://{slug}.example.test/api/auth/"), HandleCookies = false
        });
        if (token != null) client.DefaultRequestHeaders.TryAddWithoutValidation("Authorization", prefix + token);
        if (cookie != null) client.DefaultRequestHeaders.Add("Cookie", cookie);
        return client;
    }

    private static string Issued(HttpResponseMessage response)
    {
        response.EnsureSuccessStatusCode();
        response.Headers.Contains(Header).ShouldBeTrue();
        response.Headers.GetValues("Access-Control-Expose-Headers").ShouldContain(Header);
        return response.Headers.GetValues(Header).Single();
    }

    private static async Task<(string Token, string Cookie)> Login(WebApplicationFactory<Program> host,
        string? email = null, bool existing = false)
    {
        using var browser = Client(host);
        var input = new { name = "Alex", email = email ?? $"{Guid.NewGuid():N}@example.test", password = Password };
        using var result = await browser.PostAsJsonAsync(existing ? "sign-in/email" : "sign-up/email", input, Ct);
        var token = Issued(result);
        var cookie = result.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
        (cookie.Split('=', 2)[1] == token).ShouldBeTrue();
        return (token, cookie);
    }

    private static async Task<HttpStatusCode> Status(HttpClient client) =>
        (await client.GetAsync("/account", Ct)).StatusCode;

    [Fact]
    public async Task SignedAndRawCredentialsWorkAcrossSessionEndpointsAndProtectedRoutes()
    {
        await using var host = Host();
        var (token, cookie) = await Login(host);
        foreach (var (scheme, credential) in new[] { ("bearer ", token), ("BEARER ", Uri.UnescapeDataString(token)),
                     ("BeArEr   ", token), ("Bearer ", token.Split('.')[0]) })
        {
            using var client = Client(host, credential, prefix: scheme);
            (await Status(client)).ShouldBe(HttpStatusCode.OK);
            var current = await client.GetAsync("get-session", Ct);
            current.Headers.Contains(Header).ShouldBeFalse();
            (await current.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("user").GetProperty("name").GetString().ShouldBe("Alex");
            (await client.GetFromJsonAsync<JsonElement>("list-sessions", Ct)).GetArrayLength().ShouldBe(1);
        }
        using var match = Client(host, token, cookie);
        (await Status(match)).ShouldBe(HttpStatusCode.OK);
        using var foreign = Client(host, token, slug: "two");
        (await Status(foreign)).ShouldBe(HttpStatusCode.Unauthorized);
        using var bearer = Client(host, token);
        (await bearer.PostAsJsonAsync("update-user", new { name = "New" }, Ct)).EnsureSuccessStatusCode();
        var renewed = await bearer.PostAsync("refresh-session", null, Ct);
        (Issued(renewed) == token).ShouldBeTrue();
        var logout = await bearer.PostAsync("sign-out", null, Ct);
        logout.EnsureSuccessStatusCode();
        logout.Headers.Contains(Header).ShouldBeFalse();
        (await Status(bearer)).ShouldBe(HttpStatusCode.Unauthorized);
        (await Status(match)).ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DifferentLiveCredentialsRejectBeforeWritesEvenForOneOwner(bool sameUser)
    {
        await using var host = Host();
        var email = $"{Guid.NewGuid():N}@example.test";
        var first = await Login(host, email);
        var second = await Login(host, sameUser ? email : null, sameUser);
        using var conflict = Client(host, second.Token, first.Cookie);
        (await Status(conflict)).ShouldBe(HttpStatusCode.BadRequest);
        var result = await conflict.PostAsync("sign-out", null, Ct);
        result.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await result.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("code").GetString()
            .ShouldBe("CONFLICTING_SESSION_CREDENTIALS");
        result.Headers.Contains(Header).ShouldBeFalse();
        result.Headers.Contains("Set-Cookie").ShouldBeFalse();
        using var a = Client(host, first.Token);
        using var b = Client(host, second.Token);
        (await Status(a)).ShouldBe(HttpStatusCode.OK);
        (await Status(b)).ShouldBe(HttpStatusCode.OK);
        (await a.PostAsync("sign-out", null, Ct)).EnsureSuccessStatusCode();
        (await Status(conflict)).ShouldBe(HttpStatusCode.OK);
        using var fallback = Client(host, first.Token, second.Cookie);
        (await Status(fallback)).ShouldBe(HttpStatusCode.OK);
        (await fallback.GetAsync("list-sessions", Ct)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task SignaturePolicyCookiePrefixAndRollover()
    {
        var previous = RandomNumberGenerator.GetBytes(32);
        var current = RandomNumberGenerator.GetBytes(32);
        static void Configure(SessionBearerOptions options)
        {
            options.CookiePrefix = "custom-app";
            options.RequireSignature = true;
        }
        await using var original = Host(Configure, previous);
        var first = await Login(original);
        first.Cookie.StartsWith("__Host-custom-app.session_token=", StringComparison.Ordinal).ShouldBeTrue();
        await using var rotated = Host(o => { Configure(o); o.PreviousSigningKeys = [previous]; }, current);
        var second = await Login(rotated);
        using var old = Client(rotated, first.Token);
        var updated = Issued(await old.PostAsync("refresh-session", null, Ct));
        (updated != first.Token).ShouldBeTrue();
        using var conflict = Client(rotated, first.Token, second.Cookie);
        (await Status(conflict)).ShouldBe(HttpStatusCode.BadRequest);
        foreach (var value in new[] { first.Token.Split('.')[0], "invalid.token", "unrelated-opaque-api-token" })
        {
            using var raw = Client(rotated, value);
            (await Status(raw)).ShouldBe(HttpStatusCode.Unauthorized);
            using var fallback = Client(rotated, value, second.Cookie);
            (await Status(fallback)).ShouldBe(HttpStatusCode.OK);
        }
        await using var retired = Host(o => { Configure(o); o.AllowCookieFallback = false; }, current);
        using var rejected = Client(retired, first.Token, second.Cookie);
        (await Status(rejected)).ShouldBe(HttpStatusCode.Unauthorized);
        using var accepted = Client(retired, updated);
        (await Status(accepted)).ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task JwtRemainsSeparateAndCannotUseCookieFallback()
    {
        await using var host = Host();
        var (token, cookie) = await Login(host);
        using var client = Client(host, token);
        var exchange = await client.PostAsync("application-tokens/exchange", null, Ct);
        exchange.EnsureSuccessStatusCode();
        exchange.Headers.Contains(Header).ShouldBeFalse();
        var access = (await exchange.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("accessToken").GetString();
        using var jwt = Client(host, access);
        (await Status(jwt)).ShouldBe(HttpStatusCode.OK);
        (await jwt.PostAsync("refresh-session", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await jwt.PostAsync("application-tokens/exchange", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        using var malformed = Client(host, "invalid.compact.jwt", cookie);
        (await Status(malformed)).ShouldBe(HttpStatusCode.Unauthorized);
        (await client.PostAsync("revoke-sessions", null, Ct)).EnsureSuccessStatusCode();
        (await Status(jwt)).ShouldBe(HttpStatusCode.Unauthorized);
        (await Status(client)).ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task NativeClientAndTenantOptIn()
    {
        await using var host = Host(o => o.EnabledForTenant = slug => slug == "one");
        using var owner = host.Services.CreateScope();
        var services = owner.ServiceProvider;
        services.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var result = await services.GetRequiredService<IAuthService>().SignUpAsync(
            new($"{Guid.NewGuid():N}@example.test", Password, "Native"), Ct);
        result.IsSuccess.ShouldBeTrue();
        var issued = services.GetRequiredService<SessionBearerClient>().Token;
        (issued != null).ShouldBeTrue();
        using var other = host.Services.CreateScope();
        var native = other.ServiceProvider;
        native.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        native.GetRequiredService<SessionBearerClient>().UseToken(issued!);
        (await native.GetRequiredService<ISessionService>().GetSessionAsync(Ct)).Value!.User.Name.ShouldBe("Native");
        using var disabled = Client(host, slug: "two");
        var signup = await disabled.PostAsJsonAsync("sign-up/email",
            new SignUpRequest($"{Guid.NewGuid():N}@example.test", Password, "Disabled"), Ct);
        signup.EnsureSuccessStatusCode();
        signup.Headers.Contains(Header).ShouldBeFalse();
        var cookie = signup.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
        using var raw = Client(host, cookie.Split('=')[1], slug: "two");
        (await Status(raw)).ShouldBe(HttpStatusCode.Unauthorized);
        using var browser = Client(host, cookie: cookie, slug: "two");
        (await Status(browser)).ShouldBe(HttpStatusCode.OK);
    }

    private sealed class Rollback : IUserProvisioningHooks
    {
        public ValueTask<bool> BeforeCommitAsync(ProvisioningRequest request, Guid userId, bool created,
            DbTransaction transaction, CancellationToken cancellation) => ValueTask.FromResult(false);
    }

    [Fact]
    public async Task NoHeaderOnRollbackOrUnfinishedMfa()
    {
        var input = new SignUpRequest($"{Guid.NewGuid():N}@example.test", Password, "MFA");
        await using var denied = Host(hooks: new Rollback());
        using var client = Client(denied);
        var failed = await client.PostAsJsonAsync("sign-up/email", input, Ct);
        failed.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        failed.Headers.Contains(Header).ShouldBeFalse();
        failed.Headers.Contains("Set-Cookie").ShouldBeFalse();
        await using var host = Host();
        using var mandatory = Client(host, slug: "mandatory");
        var setup = await mandatory.PostAsJsonAsync("sign-up/email", input, Ct);
        setup.EnsureSuccessStatusCode();
        setup.Headers.Contains(Header).ShouldBeFalse();
        var body = await setup.Content.ReadFromJsonAsync<JsonElement>(Ct);
        var code = new Totp(Base32Encoding.ToBytes(body.GetProperty("secret").GetString()!)).ComputeTotp(fixture.Now.UtcDateTime);
        var complete = await mandatory.PostAsJsonAsync("two-factor/verify-totp",
            new { challenge = body.GetProperty("challenge").GetString(), code }, Ct);
        using var authenticated = Client(host, Issued(complete), slug: "mandatory");
        (await Status(authenticated)).ShouldBe(HttpStatusCode.OK);
    }

    private sealed class Guard : IPluginGuard
    {
        public int Calls { get; private set; }
        public ValueTask<bool> AllowAsync(Guid tenantId, string route, CancellationToken cancellation)
        {
            Calls++;
            return ValueTask.FromResult(true);
        }
    }

    [Fact]
    public async Task ConflictPrecedesPluginGuardAndOriginsStillApply()
    {
        var guard = new Guard();
        await using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
        {
            services.AddSingleton<IPluginGuard>(guard);
            services.AddAuthBearer(RandomNumberGenerator.GetBytes(32));
        }));
        var first = await Login(host);
        var second = await Login(host);
        using var mixed = Client(host, first.Token, second.Cookie);
        (await mixed.GetAsync("two-factor/methods", Ct)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        guard.Calls.ShouldBe(0);
        using var valid = Client(host, first.Token);
        await valid.GetAsync("two-factor/methods", Ct);
        guard.Calls.ShouldBe(1);
        valid.DefaultRequestHeaders.Add("Origin", "https://other.example.test");
        (await valid.PostAsync("sign-out", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        using var check = Client(host, first.Token);
        (await Status(check)).ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task ExpiredSessionCannotBeRenewedAndLiveCookieWins()
    {
        await using var host = Host();
        using var client = Client(host, slug: "short");
        async Task<HttpResponseMessage> Register() => await client.PostAsJsonAsync("sign-up/email",
            new SignUpRequest($"{Guid.NewGuid():N}@example.test", Password, "Short"), Ct);
        var expired = Issued(await Register());
        fixture.Advance(TimeSpan.FromMinutes(11));
        using var old = Client(host, expired, slug: "short");
        (await Status(old)).ShouldBe(HttpStatusCode.Unauthorized);
        var renewal = await old.PostAsync("refresh-session", null, Ct);
        renewal.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        renewal.Headers.Contains(Header).ShouldBeFalse();
        var cookie = (await Register()).Headers.GetValues("Set-Cookie").Single().Split(';')[0];
        using var fallback = Client(host, expired, cookie, "short");
        (await Status(fallback)).ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task SlidingRenewsSignedSessionsOnlyWhenDueAndOnlyOnceAcrossConcurrentReads()
    {
        await using var host = Host().WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.Configure<TenantSessionOptions>(o => o.ForTenant = (_, slug) => new()
            {
                SlidingExpiration = slug == "one", Lifetime = TimeSpan.FromMinutes(10),
                RenewalInterval = TimeSpan.FromMinutes(3), MaximumLifetime = TimeSpan.FromMinutes(14)
            })));
        var (token, cookie) = await Login(host);
        using var browser = Client(host, cookie: cookie);
        using var bearer = Client(host, token);
        using var foreign = Client(host, token, slug: "two");
        fixture.Advance(TimeSpan.FromMinutes(2));
        (await browser.GetAsync("get-session", Ct)).Headers.Contains("Set-Cookie").ShouldBeFalse();
        fixture.Advance(TimeSpan.FromMinutes(1));
        (await foreign.GetAsync("/account", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var renewed = await bearer.GetAsync("/account", Ct);
        (Issued(renewed) == token).ShouldBeTrue();
        renewed.Headers.Contains("Set-Cookie").ShouldBeTrue();
        fixture.Advance(TimeSpan.FromMinutes(4));
        var reads = await Task.WhenAll(browser.GetAsync("get-session", Ct), bearer.GetAsync("get-session", Ct));
        reads.All(r => r.IsSuccessStatusCode).ShouldBeTrue();
        reads.Count(r => r.Headers.Contains(Header)).ShouldBe(1);
        fixture.Advance(TimeSpan.FromMinutes(6));
        (await browser.GetAsync("/account", Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);
        fixture.Advance(TimeSpan.FromMinutes(1));
        var expired = await bearer.GetAsync("/account", Ct);
        expired.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        expired.Headers.Contains(Header).ShouldBeFalse();
    }
}
