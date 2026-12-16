using System.Net;
using System.Net.Http.Json;
using Auth.Core.Credentials;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class SocialTests
{
    [Theory]
    [InlineData("google")]
    [InlineData("microsoft")]
    public async Task ProviderAccessIsEncryptedRotatedAndIsolated(string provider)
    {
        using var browser = fixture.Client("one");
        var flow = await Begin(browser, provider);
        var response = await Complete(browser, flow);
        if (provider == "microsoft")
        {
            browser.DefaultRequestHeaders.Add("Cookie", flow.Cookie);
            var code = fixture.Inbox.Latest("one", email, CredentialPurpose.SocialRegistration);
            response = await browser.PostAsJsonAsync("social/confirm-email", new { token = code }, Cancellation);
        }
        var user = (await Body(response)).GetProperty("user").GetProperty("id").GetGuid();
        using var owner = fixture.Client("one");
        using var foreign = fixture.Client("two");
        owner.DefaultRequestHeaders.Add("Cookie", Cookie(response));
        foreign.DefaultRequestHeaders.Add("Cookie", Cookie(response));
        var selection = new { providerId = provider };
        const string access = "social/tokens/access";
        const string refresh = "social/tokens/refresh";
        (await foreign.PostAsJsonAsync(access, selection, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await owner.PostAsJsonAsync(refresh, new { refreshToken = "local" }, Cancellation))
            .StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var listed = await Body(await owner.GetAsync("social/accounts", Cancellation));
        listed.GetArrayLength().ShouldBe(1);
        var accountId = listed[0].GetProperty("accountId").GetGuid();
        listed[0].GetProperty("providerId").GetString().ShouldBe(provider);
        listed.ToString().ShouldNotContain("-test-first");
        (await owner.PostAsJsonAsync(access, new { accountId = Guid.NewGuid(), providerId = provider }, Cancellation))
            .StatusCode.ShouldBe(HttpStatusCode.NotFound);
        var first = await Body(await owner.PostAsJsonAsync(access, new { accountId }, Cancellation));
        first.GetProperty("accessToken").GetString().ShouldBe(provider + "-test-first");
        first.GetProperty("scopes").GetArrayLength().ShouldBe(2);
        first.TryGetProperty("refreshToken", out _).ShouldBeFalse();
        using var scope = fixture.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Cancellation)).ShouldBeTrue();
        var ciphertext = await db.SocialAccounts.Where(x => x.UserId == user)
            .Select(x => x.ProtectedGrant).SingleAsync(Cancellation);
        ciphertext.ShouldNotBeNull().ShouldNotContain(provider + "-test-");

        fixture.Advance(TimeSpan.FromSeconds(56));
        var attempts = await Task.WhenAll(owner.PostAsJsonAsync(access, selection, Cancellation),
            owner.PostAsJsonAsync(access, selection, Cancellation));
        foreach (var attempt in attempts)
            (await Body(attempt)).GetProperty("accessToken").GetString().ShouldBe(provider + "-test-second");
        for (var i = 0; i < 2; i++)
        {
            var rotated = await Body(await owner.PostAsJsonAsync(refresh, selection, Cancellation));
            rotated.GetProperty("accessToken").GetString().ShouldBe(provider + "-test-third");
            rotated.TryGetProperty("refreshToken", out _).ShouldBeFalse();
        }
        (await owner.PostAsync("sign-out", null, Cancellation)).EnsureSuccessStatusCode();
        (await owner.PostAsJsonAsync(refresh, selection, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Theory]
    [InlineData("signed-refresh", HttpStatusCode.OK, "renewed")]
    [InlineData("mismatched-refresh", HttpStatusCode.BadGateway, "original")]
    public async Task RefreshedIdentityMustMatchBeforeReplacingGrant(string scenario, HttpStatusCode status, string expected)
    {
        using var browser = fixture.Client("one");
        var response = await Complete(browser, await Begin(browser, scenario: scenario));
        browser.DefaultRequestHeaders.Add("Cookie", Cookie(response));
        var input = new { providerId = "google" };
        (await browser.PostAsJsonAsync("social/tokens/refresh", input, Cancellation)).StatusCode.ShouldBe(status);
        var access = await Body(await browser.PostAsJsonAsync("social/tokens/access", input, Cancellation));
        access.GetProperty("accessToken").GetString().ShouldBe(expected);
    }

    [Theory]
    [InlineData("no-refresh")]
    [InlineData("identity-only")]
    public async Task MissingRefreshGrantRequiresNewConsent(string scenario)
    {
        using var browser = fixture.Client("one");
        var response = await Complete(browser, await Begin(browser, scenario: scenario));
        browser.DefaultRequestHeaders.Add("Cookie", Cookie(response));
        var result = await browser.PostAsJsonAsync("social/tokens/refresh", new { providerId = "google" }, Cancellation);
        result.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await result.Content.ReadAsStringAsync(Cancellation)).ShouldContain("PROVIDER_REAUTH_REQUIRED");
    }
}
