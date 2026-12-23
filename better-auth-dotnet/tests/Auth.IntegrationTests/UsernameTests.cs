using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Abstractions;
using Auth.AspNetCore;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using OtpNet;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed class UsernameTests : IClassFixture<AuthFixture>, IDisposable
{
    private readonly AuthFixture fixture;
    private readonly WebApplicationFactory<Program> factory;
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Password = "username-test-password";

    public UsernameTests(AuthFixture fixture)
    {
        this.fixture = fixture;
        factory = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
            services.AddUsername(slug => slug switch
            {
                "closed" => null,
                "verified" => new() { SendVerificationOnSignIn = true, VerificationPage = new("https://verified.example.test/verify") },
                "two" => new() { ImmutableUsername = true, UsernameNormalization = s => s.Trim('_').ToLowerInvariant() },
                "limited" => new() { MinUsernameLength = 2, MaxUsernameLength = 4, DisplayUsernameValidator = (_, _) => ValueTask.FromResult(false) },
                "short" => new() { UsernameNormalization = null, IncludeDisplayUsername = false },
                "restricted" => new()
                {
                    UsernameNormalization = s => s.Trim().ToLowerInvariant(),
                    ValidateUsernameAfterNormalization = true,
                    UsernameValidator = (s, _) => ValueTask.FromResult(s.StartsWith("app-", StringComparison.Ordinal)),
                    DisplayUsernameNormalization = s => s.Trim(),
                    ValidateDisplayUsernameAfterNormalization = true,
                    DisplayUsernameValidator = (s, _) => ValueTask.FromResult(s == "Public")
                },
                _ => new()
            })));
    }

    public void Dispose() => factory.Dispose();

    private HttpClient Client(string slug = "one") => factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri($"https://{slug}.example.test/api/auth/"), HandleCookies = false
    });

    private static Task<HttpResponseMessage> Register(HttpClient client, string? username, string? display = null) =>
        client.PostAsJsonAsync("sign-up/email", new SignUpRequest($"{Guid.NewGuid():N}@example.test", Password,
            "Test", Username: username, DisplayUsername: display), Ct);

    private static Task<HttpResponseMessage> Login(HttpClient client, string username, string password = Password) =>
        client.PostAsJsonAsync("sign-in/username", new { username, password }, Ct);

    private static async Task<JsonElement> Body(HttpResponseMessage response)
    {
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
    }

    private static async Task Error(HttpResponseMessage response, int status, string code)
    {
        ((int)response.StatusCode).ShouldBe(status);
        response.Headers.Contains("Set-Cookie").ShouldBeFalse();
        (await response.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("code").GetString().ShouldBe(code);
    }

    private static void Attach(HttpClient client, HttpResponseMessage result) =>
        client.DefaultRequestHeaders.Add("Cookie", result.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);

    [Theory]
    [InlineData("", "USERNAME_TOO_SHORT")]
    [InlineData("ab", "USERNAME_TOO_SHORT")]
    [InlineData("abcdefghijklmnopqrstuvwxyz12345", "USERNAME_TOO_LONG")]
    [InlineData("bad-name", "INVALID_USERNAME")]
    public async Task ValidationIsShared(string username, string code)
    {
        using var client = Client();
        await Error(await Register(client, username, "Fallback"), 400, code);
        await Error(await client.PostAsJsonAsync("is-username-available", new { username }, Ct), 422, username.Length == 0 ? "INVALID_USERNAME" : code);
        if (username.Length > 0) await Error(await Login(client, username), 422, code);
    }

    [Fact]
    public async Task TenantIsolationRenameAndSessionOwnership()
    {
        using var one = Client();
        using var two = Client("two");
        using var anonymous = Client();
        var registration = await Register(one, "Demo.User_1");
        var profile = (await Body(registration)).GetProperty("user");
        profile.GetProperty("username").GetString().ShouldBe("demo.user_1");
        profile.GetProperty("displayUsername").GetString().ShouldBe("Demo.User_1");
        Attach(one, registration);
        var second = await Register(two, "DEMO.USER_1", "Public");
        (await Body(second)).GetProperty("user").GetProperty("displayUsername").GetString().ShouldBe("Public");
        Attach(two, second);
        await Error(await Register(anonymous, "demo.User_1"), 400, "USERNAME_IS_ALREADY_TAKEN");
        var check = new { username = "DEMO.USER_1" };
        (await Body(await anonymous.PostAsJsonAsync("is-username-available", check, Ct))).GetProperty("available").GetBoolean().ShouldBeFalse();
        (await anonymous.PostAsJsonAsync("update-user", check, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await two.PostAsJsonAsync("update-user", check, Ct)).EnsureSuccessStatusCode();
        await Error(await two.PostAsJsonAsync("update-user", new { username = "Changed" }, Ct), 400, "USERNAME_IS_IMMUTABLE");
        await Error(await two.PostAsJsonAsync("update-user", new { username = "___" }, Ct), 400, "USERNAME_IS_IMMUTABLE");
        (await two.PostAsJsonAsync("update-user", new { displayUsername = "Updated" }, Ct)).EnsureSuccessStatusCode();
        (await one.PostAsJsonAsync("update-user", new { username = "Changed", displayUsername = "Display" }, Ct)).EnsureSuccessStatusCode();
        await Error(await Login(anonymous, "demo.user_1"), 401, "INVALID_USERNAME_OR_PASSWORD");
        var login = await anonymous.PostAsJsonAsync("sign-in/username",
            new { username = "CHANGED", password = Password, callbackURL = "/dashboard", rememberMe = false }, Ct);
        var body = await Body(login);
        login.Headers.Location!.OriginalString.ShouldBe("/dashboard");
        body.GetProperty("user").GetProperty("displayUsername").GetString().ShouldBe("Display");
        body.GetProperty("url").GetString().ShouldBe("/dashboard");
        login.Headers.GetValues("Set-Cookie").Single().Contains("expires=", StringComparison.OrdinalIgnoreCase).ShouldBeFalse();
        (await Body(await anonymous.PostAsJsonAsync("is-username-available", check, Ct))).GetProperty("available").GetBoolean().ShouldBeTrue();
        (await Login(two, "demo.User_1")).EnsureSuccessStatusCode();
        Attach(anonymous, login);
        var renewed = await anonymous.PostAsync("refresh-session", null, Ct);
        renewed.EnsureSuccessStatusCode();
        renewed.Headers.GetValues("Set-Cookie").Single().Contains("expires=", StringComparison.OrdinalIgnoreCase).ShouldBeFalse();
    }

    [Fact]
    public async Task ConcurrentClaimsHaveOneWinner()
    {
        using var client = Client();
        var responses = await Task.WhenAll(Register(client, "RaceName"), Register(client, "racename"));
        responses.Count(r => r.IsSuccessStatusCode).ShouldBe(1);
        await Error(responses.Single(r => !r.IsSuccessStatusCode), 400, "USERNAME_IS_ALREADY_TAKEN");
    }

    [Fact]
    public async Task CustomValidationAndDisplayOnlyRegistration()
    {
        using var client = Client("restricted");
        await Error(await Register(client, "invalid"), 400, "INVALID_USERNAME");
        await Error(await Register(client, "App-Test", "Bad"), 400, "INVALID_DISPLAY_USERNAME");
        var user = (await Body(await Register(client, " App-Test ", " Public "))).GetProperty("user");
        user.GetProperty("username").GetString().ShouldBe("app-test");
        user.GetProperty("displayUsername").GetString().ShouldBe("Public");
        (await Login(client, " APP-Test ")).EnsureSuccessStatusCode();
        using var normal = Client();
        (await Body(await Register(normal, null, "DisplayOnly"))).GetProperty("user").GetProperty("username").GetString().ShouldBe("displayonly");
        (await Body(await Register(normal, null, "Not valid"))).GetProperty("user").GetProperty("username").GetString().ShouldBeNull();
        using var sensitive = Client("short");
        (await Body(await Register(sensitive, "Case", "Ignored"))).GetProperty("user").GetProperty("displayUsername").GetString().ShouldBeNull();
        (await Register(sensitive, "case")).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task VerificationAndPolicyAreCheckedAfterPassword()
    {
        using var client = Client("verified");
        (await Register(client, "VerifyUser")).EnsureSuccessStatusCode();
        await Error(await Login(client, "verifyuser", "incorrect"), 401, "INVALID_USERNAME_OR_PASSWORD");
        var before = fixture.Inbox.Messages.Count;
        await Error(await client.PostAsJsonAsync("sign-in/username",
            new UsernameSignInRequest("verifyuser", Password, CallbackURL: "/home?a=1&b=2"), Ct), 403, "EMAIL_NOT_VERIFIED");
        fixture.Inbox.Messages.Count.ShouldBe(before + 1);
        fixture.Inbox.Messages.Last().Link!.Fragment.EndsWith("callbackURL=%2Fhome%3Fa%3D1%26b%3D2", StringComparison.Ordinal).ShouldBeTrue();
        await Error(await Login(client, "verifyuser", new string('a', 129)), 400, "PASSWORD_TOO_LONG");
        await Error(await client.PostAsJsonAsync("sign-in/username",
            new UsernameSignInRequest("verifyuser", Password, CallbackURL: "//other.test"), Ct), 400, "INVALID_CALLBACK_URL");
        using var disabled = Client("closed");
        (await Login(disabled, "verifyuser")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task MfaDelaysCallbackAndHonorsSessionCookieChoice()
    {
        using var client = Client();
        (await Register(client, "FactorUser")).EnsureSuccessStatusCode();
        fixture.RequireFactorForOne = true;
        try
        {
            var challenge = await client.PostAsJsonAsync("sign-in/username",
                new UsernameSignInRequest("factoruser", Password, false, "/home"), Ct);
            var setup = await Body(challenge);
            setup.GetProperty("twoFactorRequired").GetBoolean().ShouldBeTrue();
            setup.TryGetProperty("url", out _).ShouldBeFalse();
            challenge.Headers.Contains("Set-Cookie").ShouldBeFalse();
            var code = new Totp(Base32Encoding.ToBytes(setup.GetProperty("secret").GetString()!)).ComputeTotp(fixture.Now.UtcDateTime);
            var complete = await client.PostAsJsonAsync("two-factor/verify-totp",
                new { challenge = setup.GetProperty("challenge").GetString(), code }, Ct);
            (await Body(complete)).GetProperty("url").GetString().ShouldBe("/home");
            complete.Headers.GetValues("Set-Cookie").Single().Contains("expires=", StringComparison.OrdinalIgnoreCase).ShouldBeFalse();
        }
        finally { fixture.RequireFactorForOne = false; }
    }

    [Fact]
    public async Task NativeClientCanAssignOnceAndAuthenticate()
    {
        using var scope = factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        services.GetRequiredService<IAuthContext>().UseTenant("two", IPAddress.Loopback);
        var auth = services.GetRequiredService<IAuthService>();
        var names = services.GetRequiredService<IUsernameService>();
        var account = services.GetRequiredService<IAccountService>();
        (await auth.SignUpAsync(new("native-user@example.test", Password, "Native"), Ct)).IsSuccess.ShouldBeTrue();
        (await account.UpdateProfileAsync(new() { Username = "NativeLogin" }, Ct)).IsSuccess.ShouldBeTrue();
        (await names.IsUsernameAvailableAsync(new("NATIVELOGIN"), Ct)).Value!.Available.ShouldBeFalse();
        (await auth.SignOutAsync(Ct)).IsSuccess.ShouldBeTrue();
        (await names.SignInAsync(new("nativelogin", Password), Ct)).Value!.User!.Username.ShouldBe("nativelogin");
    }

    [Fact]
    public async Task AdminNamesAndDuplicateProfileChangesAreTenantScoped()
    {
        using var scope = factory.Services.CreateScope();
        var services = scope.ServiceProvider;
        services.GetRequiredService<IAuthContext>().UsePlatform(IPAddress.Loopback);
        var admin = services.GetRequiredService<IPlatformAuthService>();
        (await admin.SignInAsync(new("owner@example.test", "platform-test-password"), Ct)).IsSuccess.ShouldBeTrue();
        var users = services.GetRequiredService<IUserService>();
        var created = await users.CreateUserAsync("one", new("admin-created@example.test", Password, "Test", Username: "AdminUser"), Ct);
        created.Value!.Username.ShouldBe("adminuser");
        created.Value.DisplayUsername.ShouldBe("AdminUser");
        foreach (var (name, code) in new[] { ("ADMINUSER", "USERNAME_IS_ALREADY_TAKEN"),
                     ("bad name", "INVALID_USERNAME"), ("a", "USERNAME_TOO_SHORT") })
        {
            var invalid = await users.CreateUserAsync("one",
                new($"{Guid.NewGuid():N}@example.test", Password, "Test", Username: name), Ct);
            invalid.ErrorCode.ShouldBe(code);
        }
        (await users.UpdateUserAsync("one", created.Value.Id, new(Username: "ADMINUSER"), Ct)).IsSuccess.ShouldBeTrue();
        (await users.UpdateUserAsync("one", created.Value.Id, new(Name: "Revised"), Ct)).IsSuccess.ShouldBeTrue();
        (await users.GetUserAsync("one", created.Value.Id, Ct)).Value!.Username.ShouldBe("adminuser");
        (await users.UpdateUserAsync("one", created.Value.Id, new(Username: "Renamed"), Ct)).IsSuccess.ShouldBeTrue();
        (await users.GetUserAsync("one", created.Value.Id, Ct)).Value!.Username.ShouldBe("renamed");
        using var other = Client();
        Attach(other, await Register(other, "OtherUser"));
        await Error(await other.PostAsJsonAsync("update-user", new { username = "RENAMED" }, Ct), 400, "USERNAME_IS_ALREADY_TAKEN");
        (await users.UpdateUserAsync("one", created.Value.Id, new(Username: "OTHERUSER"), Ct)).ErrorCode.ShouldBe("USERNAME_IS_ALREADY_TAKEN");
    }

    [Fact]
    public async Task ApplicationBearerCannotBypassImmutableName()
    {
        using var browser = Client("two");
        Attach(browser, await Register(browser, "Permanent"));
        var tokens = await Body(await browser.PostAsync("application-tokens/exchange", null, Ct));
        using var api = Client("two");
        api.DefaultRequestHeaders.Authorization = new("Bearer", tokens.GetProperty("accessToken").GetString());
        (await api.PostAsJsonAsync("update-user", new { username = "PERMANENT" }, Ct)).EnsureSuccessStatusCode();
        await Error(await api.PostAsJsonAsync("update-user", new { username = "Different" }, Ct), 400, "USERNAME_IS_IMMUTABLE");
    }

    [Fact]
    public async Task EmailAndUsernameShareOnePasswordBudget()
    {
        using var client = Client();
        var email = "shared-lockout@example.test";
        (await client.PostAsJsonAsync("sign-up/email", new SignUpRequest(email, Password, "Lock", Username: "LockUser"), Ct))
            .EnsureSuccessStatusCode();
        for (var i = 0; i < 5; i++)
            (await Login(client, "LOCKUSER", "wrong")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.PostAsJsonAsync("sign-in/email", new SignInRequest(email, Password), Ct)).StatusCode
            .ShouldBe(HttpStatusCode.TooManyRequests);
    }

    [Fact]
    public async Task CustomLengthsAndInferredDisplayName()
    {
        using var browser = Client("limited");
        var profile = (await Body(await Register(browser, "Ab"))).GetProperty("user");
        profile.GetProperty("displayUsername").GetString().ShouldBe("Ab");
        await Error(await Register(browser, "Abcde"), 400, "USERNAME_TOO_LONG");
        await Error(await browser.PostAsJsonAsync("is-username-available", new { username = "a" }, Ct), 422, "USERNAME_TOO_SHORT");
    }

    [Fact]
    public async Task SlidingPreservesBrowserOnlyCookiesAndDoesNotOverrideLogout()
    {
        await using var host = factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
            services.Configure<TenantSessionOptions>(o => o.ForTenant = (_, _) =>
                new() { SlidingExpiration = true, RenewalInterval = TimeSpan.FromMinutes(1) })));
        using var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://one.example.test/api/auth/"), HandleCookies = false
        });
        (await Register(client, "SlidingUser")).EnsureSuccessStatusCode();
        using var login = await client.PostAsJsonAsync("sign-in/username",
            new { username = "SlidingUser", password = Password, rememberMe = false }, Ct);
        Attach(client, login);
        fixture.Advance(TimeSpan.FromMinutes(2));
        var renewed = await client.GetAsync("get-session", Ct);
        renewed.Headers.GetValues("Set-Cookie").Single().Contains("expires=", StringComparison.OrdinalIgnoreCase).ShouldBeFalse();
        (await Body(renewed)).GetProperty("session").GetProperty("expiresAt").GetDateTimeOffset()
            .ShouldBe(fixture.Now.AddDays(7));
        fixture.Advance(TimeSpan.FromMinutes(2));
        var logout = await client.PostAsync("sign-out", null, Ct);
        logout.Headers.GetValues("Set-Cookie").Single().Contains("1970").ShouldBeTrue();
        (await client.GetAsync("/account", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
