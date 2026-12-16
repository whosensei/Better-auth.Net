using System.Net;
using System.Net.Http.Json;
using Auth.Core.Credentials;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class SocialTests
{
    [Theory]
    [InlineData("google")]
    [InlineData("microsoft")]
    public async Task ProviderProfileRequiresMatchingSubjectAndOwner(string provider)
    {
        using var browser = fixture.Client("one");
        var flow = await Begin(browser, provider, scenario: "profile");
        var response = await Complete(browser, flow);
        if (provider == "microsoft")
        {
            browser.DefaultRequestHeaders.Add("Cookie", flow.Cookie);
            var code = fixture.Inbox.Latest("one", email, CredentialPurpose.SocialRegistration);
            response = await browser.PostAsJsonAsync("social/confirm-email", new { token = code }, Cancellation);
        }
        using var owner = fixture.Client("one");
        owner.DefaultRequestHeaders.Add("Cookie", Cookie(response));
        var accountId = (await Body(await owner.GetAsync("social/accounts", Cancellation)))[0].GetProperty("accountId").GetGuid();
        const string info = "social/account-info";
        (await browser.PostAsJsonAsync(info, new { accountId }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await owner.PostAsJsonAsync(info, new { accountId = Guid.NewGuid() }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        var profile = await Body(await owner.PostAsJsonAsync(info, new { accountId }, Cancellation));
        profile.GetProperty("email").GetString().ShouldBe(email);
        profile.GetProperty("providerId").GetString().ShouldBe(provider);
        profile.GetProperty("accountId").GetGuid().ShouldBe(accountId);
        profile.ToString().ShouldNotContain("hidden");
        profile.ToString().ShouldNotContain("accessToken");
        var unlink = await owner.PostAsJsonAsync("social/unlink", new { accountId }, Cancellation);
        unlink.StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await unlink.Content.ReadAsStringAsync(Cancellation)).ShouldContain("LAST_SIGN_IN_METHOD");
        fixture.Advance(TimeSpan.FromMinutes(11));
        (await owner.PostAsJsonAsync("social/unlink", new { accountId }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Theory]
    [InlineData("wrong-profile")]
    [InlineData("ok")]
    public async Task ProviderProfileRejectsInvalidResponses(string scenario)
    {
        using var browser = fixture.Client("one");
        var response = await Complete(browser, await Begin(browser, scenario: scenario));
        browser.DefaultRequestHeaders.Add("Cookie", Cookie(response));
        var result = await browser.PostAsJsonAsync("social/account-info", new { providerId = "google" }, Cancellation);
        result.StatusCode.ShouldBe(HttpStatusCode.BadGateway);
    }

    [Fact]
    public async Task SocialOnlyOwnerCanLinkWithMailboxProofThenRemoveOneProvider()
    {
        using var browser = fixture.Client("one");
        var session = Cookie(await Complete(browser, await Begin(browser)));
        using var owner = fixture.Client("one");
        owner.DefaultRequestHeaders.Add("Cookie", session);
        var flow = await Begin(owner, "microsoft", link: true);
        (await Body(await Complete(browser, flow, session))).GetProperty("socialVerificationRequired").GetBoolean().ShouldBeTrue();
        owner.DefaultRequestHeaders.Remove("Cookie");
        owner.DefaultRequestHeaders.Add("Cookie", session + "; " + flow.Cookie);
        var token = fixture.Inbox.Latest("one", email, CredentialPurpose.SocialRegistration);
        (await Body(await owner.PostAsJsonAsync("social/confirm-email", new { token }, Cancellation)))
            .GetProperty("linked").GetBoolean().ShouldBeTrue();
        var list = await Body(await owner.GetAsync("social/accounts", Cancellation));
        list.GetArrayLength().ShouldBe(2);
        var accountId = list[0].GetProperty("accountId").GetGuid();
        (await owner.PostAsJsonAsync("social/unlink", new { accountId }, Cancellation)).EnsureSuccessStatusCode();
        (await owner.GetAsync("social/accounts", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Complete(browser, await Begin(browser, "microsoft"))).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task ProfilePatchesAndConfirmedDeletionAreOwnerScoped()
    {
        using var browser = fixture.Client("one");
        var input = new { email, password = Password, name = "Mira" };
        var registration = await browser.PostAsJsonAsync("sign-up/email", input, Cancellation);
        using var owner = fixture.Client("one");
        owner.DefaultRequestHeaders.Add("Cookie", Cookie(registration));
        const string update = "update-user";
        const string request = "delete-user";
        const string confirm = "delete-user/confirm";
        var proof = new { currentPassword = Password };
        (await browser.PostAsJsonAsync(update, new { name = "X" }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        foreach (var bad in new object[] { new { }, new { name = " " }, new { image = "http://example.test" },
            new { image = "https://name:pass@example.test" }, new { email }, new { emailVerified = true } })
            (await owner.PostAsJsonAsync(update, bad, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        const string image = "https://example.test/picture.png";
        (await owner.PostAsJsonAsync(update, new { image }, Cancellation)).EnsureSuccessStatusCode();
        (await owner.PostAsJsonAsync(update, new { name = " Lee " }, Cancellation)).EnsureSuccessStatusCode();
        var user = (await Body(await owner.GetAsync("get-session", Cancellation))).GetProperty("user");
        user.GetProperty("name").GetString().ShouldBe("Lee");
        user.GetProperty("image").GetString().ShouldBe(image);
        (await owner.PostAsJsonAsync(update, new { image = (string?)null }, Cancellation)).EnsureSuccessStatusCode();
        (await Body(await owner.GetAsync("get-session", Cancellation))).ToString().ShouldNotContain(image);
        (await owner.PostAsJsonAsync(request, proof, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await owner.PostAsJsonAsync("send-verification-email", new { email }, Cancellation)).EnsureSuccessStatusCode();
        var verification = fixture.Inbox.Latest("one", email, CredentialPurpose.VerifyEmail);
        (await owner.PostAsJsonAsync("verify-email", new { token = verification }, Cancellation)).EnsureSuccessStatusCode();
        (await owner.PostAsJsonAsync(request, new { currentPassword = "incorrect" }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        async Task<string> Send()
        {
            (await owner.PostAsJsonAsync(request, proof, Cancellation)).EnsureSuccessStatusCode();
            return fixture.Inbox.Latest("one", email, CredentialPurpose.DeleteAccount);
        }
        var old = await Send();
        var token = await Send();
        (await owner.PostAsJsonAsync(confirm, new { token = old }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await browser.PostAsJsonAsync(confirm, new { token }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        using var other = fixture.Client("two");
        other.DefaultRequestHeaders.Add("Cookie", Cookie(await other.PostAsJsonAsync("sign-up/email", input, Cancellation)));
        (await other.PostAsJsonAsync(confirm, new { token }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var jwt = await Body(await owner.PostAsync("application-tokens/exchange", null, Cancellation));
        var results = await Task.WhenAll(owner.PostAsJsonAsync(confirm, new { token }, Cancellation),
            owner.PostAsJsonAsync(confirm, new { token }, Cancellation));
        results.Count(r => r.IsSuccessStatusCode).ShouldBe(1);
        (await owner.PostAsJsonAsync(confirm, new { token }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        browser.DefaultRequestHeaders.Authorization = new("Bearer", jwt.GetProperty("accessToken").GetString());
        (await browser.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await other.GetAsync("/account", Cancellation)).EnsureSuccessStatusCode();
        using var fresh = fixture.Client("one");
        (await fresh.PostAsJsonAsync("sign-up/email", input, Cancellation)).EnsureSuccessStatusCode();
    }
}
