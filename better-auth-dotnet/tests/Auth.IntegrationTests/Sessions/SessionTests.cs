using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class SessionTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;
    private readonly string email = $"{Guid.NewGuid():N}@example.test";

    private async Task SignIn(HttpClient client, bool register = false, string? address = null)
    {
        client.DefaultRequestHeaders.UserAgent.ParseAdd("SessionTest/1.0");
        var body = new { email = address ?? email, password = "example-password", name = "Alex" };
        using var response = await client.PostAsJsonAsync(register ? "sign-up/email" : "sign-in/email", body, Cancellation);
        response.EnsureSuccessStatusCode();
        client.DefaultRequestHeaders.Add("Cookie", response.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
    }

    private static async Task<JsonElement> Get(HttpClient client, string route) =>
        await client.GetFromJsonAsync<JsonElement>(route, Cancellation);

    private static async Task<HttpStatusCode> Status(HttpClient client) =>
        (await client.GetAsync("/account", Cancellation)).StatusCode;

    [Fact]
    public async Task ListingAndRevocationAreBoundToOwnerAndTenant()
    {
        using var first = fixture.Client("one");
        using var second = fixture.Client("one");
        using var other = fixture.Client("one");
        using var foreign = fixture.Client("two");
        (await first.GetAsync("list-sessions", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await first.PostAsync("revoke-sessions", null, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        await SignIn(first, true);
        await SignIn(second);
        await SignIn(other, true, "other-" + email);
        await SignIn(foreign, true);

        var list = await Get(first, "list-sessions");
        list.GetArrayLength().ShouldBe(2);
        list[0].GetProperty("isCurrent").GetBoolean().ShouldBeTrue();
        list[1].GetProperty("userAgent").GetString().ShouldBe("SessionTest/1.0");
        list.ToString().ShouldNotContain("token", Case.Insensitive);
        var target = new { sessionId = list[1].GetProperty("id").GetGuid() };
        foreach (var stranger in new[] { foreign, other })
        {
            (await stranger.PostAsJsonAsync("revoke-session", target, Cancellation)).EnsureSuccessStatusCode();
            (await Status(second)).ShouldBe(HttpStatusCode.OK);
        }
        (await first.PostAsJsonAsync("revoke-session", target, Cancellation)).EnsureSuccessStatusCode();
        (await Status(second)).ShouldBe(HttpStatusCode.Unauthorized);

        using var third = fixture.Client("one");
        await SignIn(third);
        (await first.PostAsync("revoke-other-sessions", null, Cancellation)).EnsureSuccessStatusCode();
        (await Status(third)).ShouldBe(HttpStatusCode.Unauthorized);
        (await Status(first)).ShouldBe(HttpStatusCode.OK);
        (await first.PostAsync("revoke-sessions", null, Cancellation)).EnsureSuccessStatusCode();
        (await Status(first)).ShouldBe(HttpStatusCode.Unauthorized);
        (await Status(foreign)).ShouldBe(HttpStatusCode.OK);
        (await Status(other)).ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task CookieRenewalUsesTenantPolicyAndStopsAtAbsoluteLimit()
    {
        using var client = fixture.Client("short");
        (await client.PostAsync("refresh-session", null, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        await SignIn(client, true);
        var initial = (await Get(client, "get-session")).GetProperty("session");
        var start = initial.GetProperty("createdAt").GetDateTimeOffset();
        initial.GetProperty("expiresAt").GetDateTimeOffset().ShouldBe(start.AddMinutes(10));
        fixture.Advance(TimeSpan.FromMinutes(8));
        var response = await client.PostAsync("refresh-session", null, Cancellation);
        response.EnsureSuccessStatusCode();
        response.Headers.Contains("Set-Cookie").ShouldBeTrue();
        var renewed = (await Get(client, "list-sessions"))[0];
        renewed.GetProperty("expiresAt").GetDateTimeOffset().ShouldBe(start.AddMinutes(15));
        renewed.GetProperty("lastSeenAt").GetDateTimeOffset().ShouldBe(start.AddMinutes(8));
        fixture.Advance(TimeSpan.FromMinutes(7));
        (await client.PostAsync("refresh-session", null, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
