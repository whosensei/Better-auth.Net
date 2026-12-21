using System.Net;
using System.Net.Http.Json;
using Auth.GuestAccess;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Shouldly;

namespace Auth.IntegrationTests;

[Authorize]
[ApiController]
[Route("guest-test")]
public sealed class GuestTestController : ControllerBase
{
    [AllowGuest, HttpGet]
    public IActionResult Lookup() => Ok(User.Identity!.AuthenticationType);

    [Authorize(Roles = "Admin"), AllowGuest, HttpGet("admin")]
    public IActionResult Admin() => Ok();

    [HttpPost("private")]
    public IActionResult PrivateWrite() => Ok();

    [AllowGuest, HttpPost]
    public IActionResult Save(bool reject) => reject ? BadRequest() : Ok(User.Identity!.AuthenticationType);
}

public sealed class GuestAccessTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Read = "/public/countries";
    private const string Write = "/public/applications";

    private HttpClient Client(string tenant = "one")
    {
        var client = fixture.Client(tenant);
        client.DefaultRequestHeaders.Add("Origin", client.BaseAddress!.GetLeftPart(UriPartial.Authority));
        client.DefaultRequestHeaders.Add("X-Guest-Access", "1");
        return client;
    }

    private static async Task<string> Start(HttpClient client)
    {
        var response = await client.PostAsync("guest/start", null, Ct);
        response.StatusCode.ShouldBe(HttpStatusCode.NoContent);
        var header = response.Headers.GetValues("Set-Cookie").Single();
        foreach (var flag in new[] { "__host-better-auth.guest=", "secure", "httponly", "samesite=strict", "path=/" })
            header.ToLowerInvariant().Contains(flag).ShouldBeTrue();
        var cookie = header.Split(';')[0];
        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", cookie);
        return cookie;
    }

    [Fact]
    public async Task OnlyMarkedEndpointsAcceptGuestsAndOnlyInIssuingTenant()
    {
        using var client = Client();
        (await client.GetAsync(Read, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var cookie = await Start(client);
        (await client.GetAsync(Read, Ct)).EnsureSuccessStatusCode();
        (await client.GetStringAsync("/guest-test", Ct)).ShouldBe("Auth.Guest");
        (await client.GetAsync("/account", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.GetStringAsync("get-session", Ct)).ShouldBe("null");
        (await client.GetAsync("/guest-test/admin", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.PostAsync("/guest-test/private", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        using var other = Client("two");
        other.DefaultRequestHeaders.Add("Cookie", cookie);
        (await other.GetAsync(Read, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await other.PostAsync(Write, null, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.PostAsync("guest/end", null, Ct)).EnsureSuccessStatusCode();
        (await client.GetAsync(Read, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ControllerAcceptsRepeatedSavesAndLookupsUntilRevoked()
    {
        using var client = Client("two");
        await Start(client);
        (await client.PostAsync("/guest-test?reject=true", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        for (var i = 0; i < 2; i++)
        {
            var response = await client.PostAsync("/guest-test", null, Ct);
            response.StatusCode.ShouldBe(HttpStatusCode.OK);
            (await response.Content.ReadAsStringAsync(Ct)).ShouldBe("Auth.Guest");
        }
        (await client.GetAsync(Read, Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await client.PostAsync("guest/end", null, Ct)).EnsureSuccessStatusCode();
        (await client.PostAsync("/guest-test", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task MinimalApiRequiresSameOriginAndHeaderOnEveryWrite()
    {
        using var client = Client("short");
        client.DefaultRequestHeaders.Remove("X-Guest-Access");
        (await client.PostAsync("guest/start", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        client.DefaultRequestHeaders.Add("X-Guest-Access", "1");
        await Start(client);
        client.DefaultRequestHeaders.Remove("Origin");
        (await client.PostAsync(Write, null, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        client.DefaultRequestHeaders.Add("Origin", "https://other.example.test");
        (await client.PostAsync(Write, null, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        client.DefaultRequestHeaders.Remove("Origin");
        client.DefaultRequestHeaders.Add("Origin", "https://short.example.test");
        (await client.PostAsync(Write, null, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        client.DefaultRequestHeaders.Remove("X-Guest-Access");
        (await client.PostAsync(Write, null, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        client.DefaultRequestHeaders.Add("X-Guest-Access", "1");
        (await client.PostAsync(Write, null, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await client.GetAsync(Read, Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task ExpiryRotationAndThrottlingAreEnforced()
    {
        using var client = Client("closed");
        var original = await Start(client);
        await Start(client);
        using var replay = Client("closed");
        replay.DefaultRequestHeaders.Add("Cookie", original);
        (await replay.GetAsync(Read, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        for (var i = 0; i < 3; i++) await Start(client);
        (await client.PostAsync("guest/start", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        fixture.Advance(TimeSpan.FromMinutes(30));
        (await client.GetAsync(Read, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        foreach (var slug in new[] { "admin", "inactive", "unknown" })
        {
            using var denied = Client(slug);
            (await denied.PostAsync("guest/start", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        }
    }

    [Fact]
    public async Task MalformedCredentialsNeverBecomeUsersAndInvalidUserCredentialsDoNotFallBack()
    {
        using var client = Client("mail");
        var cookie = await Start(client);
        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", cookie.Replace(".guest=", ".session_token="));
        (await client.GetAsync("/account", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", cookie + "; __Host-better-auth.session_token=invalid");
        (await client.GetAsync(Read, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", cookie[..^1] + "Z");
        (await client.GetAsync(Read, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task SubmissionLimitHasRetryDelay()
    {
        using var client = Client("social");
        await Start(client);
        for (var i = 0; i < 10; i++)
            (await client.PostAsync(Write, null, Ct)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        var limited = await client.PostAsync(Write, null, Ct);
        limited.StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        limited.Headers.RetryAfter.ShouldNotBeNull();
    }

    [Fact]
    public async Task UserSessionTakesPrecedenceOnGuestEndpoints()
    {
        using var client = Client();
        var guest = await Start(client);
        var response = await client.PostAsJsonAsync("sign-up/email",
            new { email = "regular@example.test", password = "ordinary-test-password", name = "Ordinary" }, Ct);
        response.EnsureSuccessStatusCode();
        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", guest + "; " + response.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        (await client.GetStringAsync("/guest-test", Ct)).ShouldBe("Auth");
        (await client.PostAsync("/guest-test", null, Ct)).StatusCode.ShouldBe(HttpStatusCode.OK);
        using var replay = Client();
        replay.DefaultRequestHeaders.Add("Cookie", guest);
        (await replay.GetAsync(Read, Ct)).EnsureSuccessStatusCode();
    }
}
