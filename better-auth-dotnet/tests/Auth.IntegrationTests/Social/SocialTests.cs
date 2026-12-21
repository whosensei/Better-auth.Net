using Auth.AspNetCore;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class SocialTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private const string Password = "test-user-password";
    private readonly string email = $"{Guid.NewGuid():N}@example.test";
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;
    private sealed record Callback(string State, string Code, string Cookie);

    private static async Task<JsonElement> Body(HttpResponseMessage response)
    {
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
    }

    private static string Cookie(HttpResponseMessage response) =>
        response.Headers.GetValues("Set-Cookie").Single().Split(';')[0];

    private async Task<Callback> Begin(HttpClient client, string provider = "google", bool link = false, string scenario = "ok")
    {
        var result = await client.PostAsJsonAsync("social/start",
            new { provider, link, currentPassword = link ? Password : null }, Cancellation);
        var url = new Uri((await Body(result)).GetProperty("url").GetString()!);
        var query = QueryHelpers.ParseQuery(url.Query);
        query["code_challenge_method"].ToString().ShouldBe("S256");
        query.ContainsKey("client_secret").ShouldBeFalse();
        var code = string.Join("|", query["nonce"].ToString(), query["code_challenge"].ToString(), email, scenario);
        return new Callback(query["state"].ToString(), code, Cookie(result));
    }

    private static Task<HttpResponseMessage> Complete(HttpClient client, Callback callback, string? session = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "social/complete")
        {
            Content = JsonContent.Create(new { callback.State, callback.Code })
        };
        request.Headers.Add("Cookie", session == null ? callback.Cookie : callback.Cookie + "; " + session);
        return client.SendAsync(request, Cancellation);
    }

    [Fact]
    public async Task UsernameMappingOnlyAppliesToNewSocialProfiles()
    {
        var mapped = "Social.Name";
        await using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
            services.AddUsername(_ => new() { SocialUsername = (_, _) => mapped })));
        using var browser = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://one.example.test/api/auth/"), HandleCookies = false
        });
        var first = await Body(await Complete(browser, await Begin(browser)));
        first.GetProperty("user").GetProperty("username").GetString().ShouldBe("social.name");
        mapped = "Changed";
        var next = await Body(await Complete(browser, await Begin(browser)));
        next.GetProperty("user").GetProperty("username").GetString().ShouldBe("social.name");
    }
}
