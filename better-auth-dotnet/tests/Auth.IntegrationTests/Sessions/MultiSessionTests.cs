using System.Net;
using System.Net.Http.Json;
using Auth.Abstractions;
using Auth.AspNetCore;
using Auth.SqlServer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed class MultiSessionTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private const string List = "multi-session/list-device-sessions";
    private const string Switch = "multi-session/set-active";
    private const string Remove = "multi-session/revoke";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private WebApplicationFactory<Program> Host() => fixture.Factory.WithWebHostBuilder(builder =>
        builder.ConfigureServices(services => services.AddAuthMultiSession(2)));

    private static HttpClient Browser(WebApplicationFactory<Program> host, string slug = "one", string? cookie = null)
    {
        var browser = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri($"https://{slug}.example.test/api/auth/"), HandleCookies = cookie == null
        });
        if (cookie != null) browser.DefaultRequestHeaders.Add("Cookie", cookie);
        return browser;
    }

    private static async Task<string> Login(HttpClient browser, string email, bool existing = false)
    {
        var body = new { name = "Sam", email, password = "fixture-session-password" };
        using var result = await browser.PostAsJsonAsync(existing ? "sign-in/email" : "sign-up/email", body, Ct);
        result.EnsureSuccessStatusCode();
        return result.Headers.GetValues("Set-Cookie").Single(c => c.Contains(".device_")).Split(';')[0];
    }

    private static async Task<CurrentSession[]> Accounts(HttpClient browser) =>
        (await browser.GetFromJsonAsync<CurrentSession[]>(List, Ct))!;

    [Fact]
    public async Task OnlyHeldTenantSessionsCanBeActivatedOrRevoked()
    {
        using var disabled = fixture.Client("one");
        (await disabled.GetAsync(List, Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        await using var host = Host();
        using var browser = Browser(host);
        var email = $"{Guid.NewGuid():N}@example.test";
        var cookie = await Login(browser, email);
        var first = (await Accounts(browser)).Single().Session.Id;
        var body = new { sessionId = first };
        await Login(browser, $"{Guid.NewGuid():N}@example.test");
        var second = (await Accounts(browser)).Single(a => a.Session.IsCurrent).Session.Id;
        (await browser.GetAsync(List, Ct)).Headers.CacheControl!.NoStore.ShouldBeTrue();
        foreach (var other in new[] { Browser(host), Browser(host, "two", cookie),
                     Browser(host, cookie: cookie + "x"), Browser(host, cookie: cookie.Replace("device_0", "device_1")) })
        {
            using (other)
            {
                (await Accounts(other)).ShouldBeEmpty();
                (await other.PostAsJsonAsync(Switch, body, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
                (await other.PostAsJsonAsync(Remove, body, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            }
        }
        using var held = Browser(host, cookie: cookie);
        (await held.PostAsJsonAsync(Switch, body, Ct)).EnsureSuccessStatusCode();
        (await browser.PostAsJsonAsync(Switch, body, Ct)).EnsureSuccessStatusCode();
        (await browser.GetFromJsonAsync<CurrentSession>("get-session", Ct))!.User.Email.ShouldBe(email);
        (await browser.PostAsJsonAsync(Remove, body, Ct)).EnsureSuccessStatusCode();
        (await browser.GetFromJsonAsync<CurrentSession>("get-session", Ct))!.Session.Id.ShouldBe(second);
        (await held.PostAsJsonAsync(Switch, body, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await browser.PostAsJsonAsync(Remove, new { sessionId = second }, Ct)).EnsureSuccessStatusCode();
        (await browser.GetAsync("/account", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ReplacementCapacityAndSignOutInvalidateSavedCopies()
    {
        await using var host = Host();
        using var browser = Browser(host);
        var email = $"{Guid.NewGuid():N}@example.test";
        var original = await Login(browser, email);
        var replacement = await Login(browser, email, true);
        using var old = Browser(host, cookie: original);
        (await Accounts(old)).ShouldBeEmpty();
        (await Accounts(browser)).Length.ShouldBe(1);
        fixture.Advance(TimeSpan.FromMinutes(1));
        var second = await Login(browser, $"{Guid.NewGuid():N}@example.test");
        var third = await Login(browser, $"{Guid.NewGuid():N}@example.test");
        (await Accounts(browser)).Length.ShouldBe(2);
        using var evicted = Browser(host, cookie: replacement);
        (await Accounts(evicted)).ShouldBeEmpty();
        using var copy = Browser(host, cookie: second + "; " + third);
        (await Accounts(copy)).Length.ShouldBe(2);
        (await browser.PostAsync("sign-out", null, Ct)).EnsureSuccessStatusCode();
        (await Accounts(copy)).ShouldBeEmpty();
        (await Accounts(browser)).ShouldBeEmpty();
    }

    [Fact]
    public async Task NativeClientCanSwitchSignedCookiesButExplicitBearerCannotSelectAccounts()
    {
        await using var host = fixture.Factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services =>
            {
                services.AddAuthMultiSession();
                services.AddAuthBearer(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32),
                    options => options.RequireSignature = true);
            }));
        using var scope = host.Services.CreateScope();
        var services = scope.ServiceProvider;
        services.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var auth = services.GetRequiredService<IAuthService>();
        var accounts = services.GetRequiredService<IMultiSessionService>();
        var bearer = services.GetRequiredService<SessionBearerClient>();
        foreach (var name in new[] { "One", "Two" })
            (await auth.SignUpAsync(new($"{Guid.NewGuid():N}@example.test", "fixture-session-password", name), Ct))
                .IsSuccess.ShouldBeTrue();
        var list = (await accounts.ListDeviceSessionsAsync(Ct)).Value!;
        list.Count.ShouldBe(2);
        var first = new DeviceSessionRequest(list.Single(a => !a.Session.IsCurrent).Session.Id);
        (await accounts.SetActiveSessionAsync(first, Ct)).Value!.User.Name.ShouldBe("One");
        var sessions = services.GetRequiredService<ISessionService>();
        (await sessions.GetSessionAsync(Ct)).Value!.Session.Id.ShouldBe(first.SessionId);
        (await sessions.RefreshSessionAsync(Ct)).IsSuccess.ShouldBeTrue();
        bearer.UseToken(bearer.Token!);
        (await accounts.ListDeviceSessionsAsync(Ct)).StatusCode.ShouldBe(401);
        (await accounts.SetActiveSessionAsync(first, Ct)).StatusCode.ShouldBe(401);
        (await accounts.RevokeDeviceSessionAsync(first, Ct)).StatusCode.ShouldBe(401);
    }

    [Fact]
    public async Task PolicyAndExpiryAreRecheckedBeforeSwitching()
    {
        await using var host = Host();
        using var browser = Browser(host);
        await Login(browser, $"{Guid.NewGuid():N}@example.test");
        var sessionId = (await Accounts(browser)).Single().Session.Id;
        fixture.RequireFactorForOne = true;
        try
        {
            (await Accounts(browser)).ShouldBeEmpty();
            (await browser.PostAsJsonAsync(Switch, new { sessionId }, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await browser.PostAsync("sign-out", null, Ct)).EnsureSuccessStatusCode();
        }
        finally
        {
            fixture.RequireFactorForOne = false;
        }

        using var shortLived = Browser(host, "short");
        var cookie = await Login(shortLived, $"{Guid.NewGuid():N}@example.test");
        sessionId = (await Accounts(shortLived)).Single().Session.Id;
        fixture.Advance(TimeSpan.FromMinutes(11));
        using var stale = Browser(host, "short", cookie);
        (await Accounts(stale)).ShouldBeEmpty();
        (await stale.PostAsJsonAsync(Switch, new { sessionId }, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ConcurrentSwitchCannotRestoreRevokedSessionOrAffectAnotherBrowser()
    {
        await using var host = Host();
        using var browser = Browser(host);
        var email = $"{Guid.NewGuid():N}@example.test";
        var cookie = await Login(browser, email);
        var sessionId = (await Accounts(browser)).Single().Session.Id;
        using var other = Browser(host);
        await Login(other, email, true);
        using var copy = Browser(host, cookie: cookie);
        var switching = browser.PostAsJsonAsync(Switch, new { sessionId }, Ct);
        var revoking = copy.PostAsJsonAsync(Remove, new { sessionId }, Ct);
        await Task.WhenAll(switching, revoking);
        (await revoking).EnsureSuccessStatusCode();
        (await switching).StatusCode.ShouldBeOneOf(HttpStatusCode.OK, HttpStatusCode.Unauthorized);
        (await browser.GetAsync("/account", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Accounts(browser)).ShouldBeEmpty();
        (await other.GetAsync("/account", Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task DefaultLimitKeepsFiveAccountsAndSignOutPreservesOtherDevices()
    {
        await using var host = fixture.Factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddAuthMultiSession()));
        using var browser = Browser(host);
        for (var i = 0; i < 5; i++)
            await Login(browser, $"{Guid.NewGuid():N}@example.test");
        var email = $"{Guid.NewGuid():N}@example.test";
        await Login(browser, email);
        var held = await Accounts(browser);
        held.Length.ShouldBe(5);
        held.Single(a => a.Session.IsCurrent).User.Email.ShouldBe(email);
        using var other = Browser(host);
        await Login(other, email, true);
        (await browser.PostAsync("sign-out", null, Ct)).EnsureSuccessStatusCode();
        (await Accounts(browser)).ShouldBeEmpty();
        (await other.GetAsync("/account", Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task SuspendedAccountCannotBeListedOrSelected()
    {
        await using var host = Host();
        using var browser = Browser(host);
        await Login(browser, $"{Guid.NewGuid():N}@example.test");
        var session = (await Accounts(browser)).Single().Session;
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Ct)).ShouldBeTrue();
        var until = fixture.Now.AddHours(1);
        await db.Users.Where(u => u.Id == session.UserId)
            .ExecuteUpdateAsync(set => set.SetProperty(u => u.SuspendedUntil, until), Ct);
        (await Accounts(browser)).ShouldBeEmpty();
        (await browser.PostAsJsonAsync(Switch, new DeviceSessionRequest(session.Id), Ct))
            .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task RetainedProtectionKeysAllowSignOutAcrossRotation()
    {
        var directory = Directory.CreateTempSubdirectory();
        WebApplicationFactory<Program> Replica() => fixture.Factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services =>
            {
                services.AddDataProtection().PersistKeysToFileSystem(directory).SetApplicationName("MultiSessionTests");
                services.AddAuthMultiSession();
            }));
        try
        {
            await using var first = Replica();
            using var browser = Browser(first);
            var cookie = await Login(browser, $"{Guid.NewGuid():N}@example.test");
            var manager = first.Services.GetRequiredService<IKeyManager>();
            var now = DateTimeOffset.UtcNow;
            manager.CreateNewKey(now, now.AddDays(90));
            manager.GetAllKeys().Count.ShouldBeGreaterThan(1);
            await using var second = Replica();
            using var rotated = Browser(second, cookie: cookie);
            (await Accounts(rotated)).Length.ShouldBe(1);
            (await rotated.PostAsync("sign-out", null, Ct)).EnsureSuccessStatusCode();
            (await Accounts(browser)).ShouldBeEmpty();
            (await browser.GetAsync("/account", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
