using System.Net;
using System.Net.Http.Json;
using Shouldly;

namespace Auth.IntegrationTests;

public class AuthTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private async Task<HttpClient> PlatformClient()
    {
        var client = fixture.Client("admin");
        var credentials = new { email = "owner@example.test", password = "platform-test-password" };
        var login = await client.PostAsJsonAsync("/api/platform/sign-in/email", credentials, Cancellation);
        login.EnsureSuccessStatusCode();
        var cookie = login.Headers.GetValues("Set-Cookie").Single();
        cookie.ShouldContain("samesite=strict");
        client.DefaultRequestHeaders.Add("Cookie", cookie.Split(';')[0]);
        return client;
    }

    [Fact]
    public async Task PlatformProvisionsClosedTenantAndFirstOrgUser()
    {
        using var admin = await PlatformClient();
        var created = await admin.PostAsJsonAsync("/api/platform/tenants", new { slug = "New-Co" }, Cancellation);
        created.StatusCode.ShouldBe(HttpStatusCode.Created);
        using var tenant = fixture.Client("new-co");
        var input = new { email = "first@example.test", password = "first-test-password", name = "First" };
        (await tenant.PostAsJsonAsync("sign-up/email", input, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        const string users = "/api/platform/tenants/new-co/users";
        var provision = await admin.PostAsJsonAsync(users, input, Cancellation);
        provision.StatusCode.ShouldBe(HttpStatusCode.Created);
        provision.Headers.Contains("Set-Cookie").ShouldBeFalse();
        (await admin.PostAsJsonAsync(users, input, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        var login = await tenant.PostAsJsonAsync("sign-in/email", input, Cancellation);
        login.StatusCode.ShouldBe(HttpStatusCode.OK);
        using var ordinary = fixture.Client("admin");
        ordinary.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        (await ordinary.PostAsJsonAsync(users, input, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await ordinary.PostAsJsonAsync("/api/platform/sign-in/email", input, Cancellation))
            .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await admin.PostAsync("/api/platform/sign-out", null, Cancellation)).EnsureSuccessStatusCode();
        (await admin.PostAsJsonAsync(users, input, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task PlatformChecksHostOriginSessionAndSlug()
    {
        const string path = "/api/platform/tenants";
        var input = new { slug = "one" };
        using var tenant = fixture.Client("one");
        (await tenant.PostAsJsonAsync(path, input, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        using var anonymous = fixture.Client("admin");
        (await anonymous.PostAsJsonAsync(path, input, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        using var admin = await PlatformClient();
        (await admin.PostAsJsonAsync(path, input, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await admin.PostAsJsonAsync(path, new { slug = "admin" }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        admin.DefaultRequestHeaders.Add("Origin", "https://one.example.test");
        (await admin.PostAsJsonAsync(path, input, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        admin.DefaultRequestHeaders.Remove("Origin");
        fixture.Advance(TimeSpan.FromHours(1));
        (await admin.PostAsJsonAsync(path, input, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task CredentialsAndSessionsAreIndependent()
    {
        using var one = fixture.Client("one");
        using var two = fixture.Client("two");
        var first = new { email = "alex@example.test", password = "one-password", name = "Alex One" };
        var second = first with { password = "two-password", name = "Alex Two" };
        var signup = await one.PostAsJsonAsync("sign-up/email", first, Cancellation);
        signup.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await two.PostAsJsonAsync("sign-up/email", second, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await two.PostAsJsonAsync("sign-in/email", first, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var login = await one.PostAsJsonAsync("sign-in/email", first, Cancellation);
        login.StatusCode.ShouldBe(HttpStatusCode.OK);
        var cookie = login.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
        one.DefaultRequestHeaders.Add("Cookie", cookie);
        two.DefaultRequestHeaders.Add("Cookie", cookie);
        (await one.GetStringAsync("/account", Cancellation)).ShouldContain("Alex One");
        (await two.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await two.GetStringAsync("get-session", Cancellation)).ShouldBe("null");
        (await two.PostAsync("sign-out", null, Cancellation)).EnsureSuccessStatusCode();
        (await one.GetStringAsync("get-session", Cancellation)).ShouldContain("Alex One");
        (await one.PostAsync("sign-out", null, Cancellation)).EnsureSuccessStatusCode();
        (await one.GetStringAsync("get-session", Cancellation)).ShouldBe("null");
        (await one.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task DuplicateRegistrationIsAtomic()
    {
        using var client = fixture.Client("one");
        var input = new { email = "race@example.test", password = "race-password", name = "Race" };
        var results = await Task.WhenAll(
            client.PostAsJsonAsync("sign-up/email", input, Cancellation),
            client.PostAsJsonAsync("sign-up/email", input with { email = "RACE@example.test" }, Cancellation));
        results.Count(r => r.StatusCode == HttpStatusCode.OK).ShouldBe(1);
        results.Count(r => r.StatusCode == HttpStatusCode.Conflict).ShouldBe(1);
    }

    [Fact]
    public async Task ExpiredSessionsReturnJsonNull()
    {
        using var client = fixture.Client("one");
        var credentials = new { email = "expire@example.test", password = "long-password", name = "Expiry" };
        var response = await client.PostAsJsonAsync("sign-up/email", credentials, Cancellation);
        var header = response.Headers.GetValues("Set-Cookie").Single();
        header.ShouldContain("secure");
        header.ShouldContain("httponly");
        header.ShouldNotContain("domain=");
        client.DefaultRequestHeaders.Add("Cookie", header.Split(';')[0]);
        (await client.GetStringAsync("get-session", Cancellation)).ShouldContain("Expiry");
        fixture.Advance(TimeSpan.FromDays(7));
        (await client.GetStringAsync("get-session", Cancellation)).ShouldBe("null");
    }

    [Fact]
    public async Task RejectsForeignOrigin()
    {
        using var client = fixture.Client("one");
        client.DefaultRequestHeaders.Add("Origin", "https://two.example.test");
        (await client.PostAsync("sign-out", null, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Theory]
    [InlineData("invalid", "long-password")]
    [InlineData("user@example.test", "short")]
    public async Task RejectsInvalidCredentials(string email, string password)
    {
        using var client = fixture.Client("one");
        var response = await client.PostAsJsonAsync("sign-up/email", new { email, password, name = "Test" }, Cancellation);
        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Theory]
    [InlineData("inactive", 404)]
    [InlineData("unknown", 404)]
    [InlineData("closed", 403)]
    public async Task RegistrationRespectsTenantPolicy(string slug, int status)
    {
        using var client = fixture.Client(slug);
        var response = await client.PostAsJsonAsync("sign-up/email", new { }, Cancellation);
        ((int)response.StatusCode).ShouldBe(status);
    }
}
