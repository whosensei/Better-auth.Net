using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class SessionTests
{
    [Fact]
    public async Task BearerRequiresLiveSessionAndRefreshRotatesAtomically()
    {
        using var browser = fixture.Client("one");
        using var api = fixture.Client("one");
        using var foreign = fixture.Client("two");
        (await api.PostAsync("application-tokens/exchange", null, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        await SignIn(browser, true);
        var issued = await browser.PostAsync("application-tokens/exchange", null, Cancellation);
        issued.EnsureSuccessStatusCode();
        var pair = await issued.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        var access = pair.GetProperty("accessToken").GetString();
        var refresh = new { refreshToken = pair.GetProperty("refreshToken").GetString() };
        api.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", access);
        foreign.DefaultRequestHeaders.Authorization = api.DefaultRequestHeaders.Authorization;
        (await Status(api)).ShouldBe(HttpStatusCode.OK);
        (await Status(foreign)).ShouldBe(HttpStatusCode.Unauthorized);
        (await foreign.PostAsJsonAsync("application-tokens/refresh", refresh, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await api.PostAsync("application-tokens/exchange", null, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await api.PostAsync("refresh-session", null, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        fixture.Advance(TimeSpan.FromMinutes(15));
        (await Status(api)).ShouldBe(HttpStatusCode.Unauthorized);
        var attempts = await Task.WhenAll(api.PostAsJsonAsync("application-tokens/refresh", refresh, Cancellation),
            api.PostAsJsonAsync("application-tokens/refresh", refresh, Cancellation));
        attempts.Count(r => r.StatusCode == HttpStatusCode.Unauthorized).ShouldBe(1);
        var rotated = await attempts.Single(r => r.IsSuccessStatusCode).Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        api.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            rotated.GetProperty("accessToken").GetString());
        (await Status(api)).ShouldBe(HttpStatusCode.OK);
        (await browser.PostAsync("sign-out", null, Cancellation)).EnsureSuccessStatusCode();
        (await Status(api)).ShouldBe(HttpStatusCode.Unauthorized);
        var next = new { refreshToken = rotated.GetProperty("refreshToken").GetString() };
        (await api.PostAsJsonAsync("application-tokens/refresh", next, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task MalformedAuthorizationDoesNotFallBackToCookie()
    {
        using var client = fixture.Client("one");
        await SignIn(client, true);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "invalid");
        (await Status(client)).ShouldBe(HttpStatusCode.Unauthorized);
        (await client.PostAsJsonAsync("application-tokens/refresh", new { refreshToken = "short" }, Cancellation))
            .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task CredentialChangeInvalidatesAccessAndRefreshImmediately()
    {
        using var client = fixture.Client("one");
        using var api = fixture.Client("one");
        await SignIn(client, true);
        using var response = await client.PostAsync("application-tokens/exchange", null, Cancellation);
        var pair = await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        api.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            pair.GetProperty("accessToken").GetString());
        (await Status(api)).ShouldBe(HttpStatusCode.OK);

        var change = new { currentPassword = "example-password", newPassword = "changed-password" };
        (await client.PostAsJsonAsync("change-password", change, Cancellation)).EnsureSuccessStatusCode();
        (await Status(api)).ShouldBe(HttpStatusCode.Unauthorized);
        var refresh = new { refreshToken = pair.GetProperty("refreshToken").GetString() };
        (await api.PostAsJsonAsync("application-tokens/refresh", refresh, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task AccessAndRefreshCannotOutliveShortTenantSession()
    {
        using var client = fixture.Client("short");
        using var api = fixture.Client("short");
        await SignIn(client, true);
        var session = (await Get(client, "get-session")).GetProperty("session");
        var expiry = session.GetProperty("expiresAt").GetDateTimeOffset().ToUnixTimeSeconds();
        using var response = await client.PostAsync("application-tokens/exchange", null, Cancellation);
        var pair = await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        pair.GetProperty("expiresAt").GetDateTimeOffset().ToUnixTimeSeconds().ShouldBe(expiry);
        fixture.Advance(TimeSpan.FromMinutes(10));
        var refresh = new { refreshToken = pair.GetProperty("refreshToken").GetString() };
        (await api.PostAsJsonAsync("application-tokens/refresh", refresh, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task RenewedCookieDoesNotReviveAnExpiredRefreshCredential()
    {
        using var browser = fixture.Client("short");
        await SignIn(browser, true);
        using var issue = await browser.PostAsync("application-tokens/exchange", null, Cancellation);
        var pair = await issue.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
        fixture.Advance(TimeSpan.FromMinutes(5));
        (await browser.PostAsync("refresh-session", null, Cancellation)).EnsureSuccessStatusCode();
        fixture.Advance(TimeSpan.FromMinutes(5));
        (await Status(browser)).ShouldBe(HttpStatusCode.OK);
        var proof = new { refreshToken = pair.GetProperty("refreshToken").GetString() };
        (await browser.PostAsJsonAsync("application-tokens/refresh", proof, Cancellation))
            .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
