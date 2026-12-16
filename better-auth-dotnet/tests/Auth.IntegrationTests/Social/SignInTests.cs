using System.Net;
using System.Net.Http.Json;
using Auth.Core.Credentials;
using OtpNet;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class SocialTests
{
    [Fact]
    public async Task SocialFactorManagementRequiresOptInAndRecentLogin()
    {
        using var browser = fixture.Client("one");
        using var owner = fixture.Client("one");
        owner.DefaultRequestHeaders.Add("Cookie", Cookie(await Complete(browser, await Begin(browser))));
        Task<HttpResponseMessage> Enable() =>
            owner.PostAsJsonAsync("two-factor/enable", new { method = "totp" }, Cancellation);
        (await Enable()).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        try
        {
            fixture.FactorPolicyForOne = new Auth.TwoFactor.TwoFactorPolicy { AllowPasswordless = true };
            var setup = await Body(await Enable());
            var secret = setup.GetProperty("secret").GetString()!;
            var code = new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(fixture.Now.UtcDateTime);
            var challenge = setup.GetProperty("challenge").GetString();
            var response = await owner.PostAsJsonAsync("two-factor/verify-totp", new { challenge, code }, Cancellation);
            response.EnsureSuccessStatusCode();
            using var active = fixture.Client("one");
            active.DefaultRequestHeaders.Add("Cookie", Cookie(response));
            const string path = "two-factor/get-totp-uri";
            (await active.PostAsJsonAsync(path, new { }, Cancellation)).EnsureSuccessStatusCode();
            fixture.Advance(TimeSpan.FromMinutes(10));
            (await active.PostAsJsonAsync(path, new { }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }
        finally { fixture.FactorPolicyForOne = null; }
    }

    [Theory]
    [InlineData("google")]
    [InlineData("microsoft")]
    public async Task SocialOnlyTenantRequiresLocalMfaBeforeSessionAndJwt(string provider)
    {
        using var client = fixture.Client("social");
        var flow = await Begin(client, provider);
        var response = await Complete(client, flow);
        if (provider == "microsoft")
        {
            (await Body(response)).GetProperty("socialVerificationRequired").GetBoolean().ShouldBeTrue();
            var token = fixture.Inbox.Latest("social", email, CredentialPurpose.SocialRegistration);
            var path = "social/confirm-email";
            (await client.PostAsJsonAsync(path, new { token }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            client.DefaultRequestHeaders.Add("Cookie", flow.Cookie);
            response = await client.PostAsJsonAsync(path, new { token }, Cancellation);
            (await client.PostAsJsonAsync(path, new { token }, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            client.DefaultRequestHeaders.Clear();
        }

        response.Headers.Contains("Set-Cookie").ShouldBeFalse();
        (await client.PostAsync("application-tokens/exchange", null, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var setup = await Body(response);
        setup.GetProperty("twoFactorMethods").GetArrayLength().ShouldBe(2);
        var secret = setup.GetProperty("secret").GetString()!;
        var code = new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(fixture.Now.UtcDateTime);
        var challenge = setup.GetProperty("challenge").GetString();
        var session = await client.PostAsJsonAsync("two-factor/verify-totp", new { challenge, code }, Cancellation);
        var user = (await Body(session)).GetProperty("user");
        user.GetProperty("emailVerified").GetBoolean().ShouldBeTrue();
        using var active = fixture.Client("social");
        active.DefaultRequestHeaders.Add("Cookie", Cookie(session));
        var tokens = await Body(await active.PostAsync("application-tokens/exchange", null, Cancellation));
        using var bearer = fixture.Client("social");
        bearer.DefaultRequestHeaders.Authorization = new("Bearer", tokens.GetProperty("accessToken").GetString());
        (await bearer.GetAsync("/account", Cancellation)).EnsureSuccessStatusCode();
        fixture.DisableSocial = true;
        try
        {
            (await active.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await bearer.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            var refreshToken = tokens.GetProperty("refreshToken").GetString();
            (await active.PostAsJsonAsync("application-tokens/refresh", new { refreshToken }, Cancellation))
                .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }
        finally { fixture.DisableSocial = false; }
        var again = await Complete(client, await Begin(client, provider));
        (await Body(again)).GetProperty("operation").GetString().ShouldBe("sign-in");
        again.Headers.Contains("Set-Cookie").ShouldBeFalse();
    }

    [Fact]
    public async Task ThirdPartyGoogleMailboxNeedsConfirmation()
    {
        using var client = fixture.Client("one");
        var result = await Body(await Complete(client, await Begin(client, scenario: "third-party")));
        result.GetProperty("socialVerificationRequired").GetBoolean().ShouldBeTrue();
    }

    [Fact]
    public async Task SameSubjectAndEmailAreIndependentAcrossTenants()
    {
        using var one = fixture.Client("one");
        using var two = fixture.Client("two");
        var first = await Begin(one);
        (await Complete(two, first)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var a = await Body(await Complete(one, first));
        var b = await Body(await Complete(two, await Begin(two)));
        a.GetProperty("user").GetProperty("id").GetGuid().ShouldNotBe(b.GetProperty("user").GetProperty("id").GetGuid());
        fixture.RequireFactorForOne = true;
        try
        {
            var setup = await Body(await Complete(one, await Begin(one)));
            setup.GetProperty("operation").GetString().ShouldBe("enroll");
        }
        finally { fixture.RequireFactorForOne = false; }
    }

    [Fact]
    public async Task ExistingEmailRequiresExplicitLinkWithTheOriginalSession()
    {
        using var client = fixture.Client("one");
        var registration = await client.PostAsJsonAsync("sign-up/email", new { email, password = Password, name = "A" }, Cancellation);
        var user = (await Body(registration)).GetProperty("user");
        var session = Cookie(registration);
        (await Complete(client, await Begin(client))).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        var invalid = await client.PostAsJsonAsync("social/start", new { provider = "google", link = true }, Cancellation);
        invalid.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        using var owner = fixture.Client("one");
        owner.DefaultRequestHeaders.Add("Cookie", session);
        var unverified = await owner.PostAsJsonAsync("social/start",
            new { provider = "google", link = true, currentPassword = Password }, Cancellation);
        unverified.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        await owner.PostAsJsonAsync("send-verification-email", new { email }, Cancellation);
        var token = fixture.Inbox.Latest("one", email, CredentialPurpose.VerifyEmail);
        (await owner.PostAsJsonAsync("verify-email", new { token }, Cancellation)).EnsureSuccessStatusCode();
        (await Complete(client, await Begin(owner, link: true))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Complete(client, await Begin(owner, link: true, scenario: "mismatch"), session))
            .StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Complete(client, await Begin(owner, link: true), session)).EnsureSuccessStatusCode();
        var result = await Body(await Complete(client, await Begin(client)));
        result.GetProperty("user").GetProperty("id").GetGuid().ShouldBe(user.GetProperty("id").GetGuid());
        var account = (await Body(await owner.GetAsync("social/accounts", Cancellation)))[0];
        account.GetProperty("providerId").GetString().ShouldBe("google");
        var accountId = account.GetProperty("accountId").GetGuid();
        (await owner.GetAsync("social/linked", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await owner.PostAsJsonAsync("social/unlink", new { accountId = Guid.NewGuid(), currentPassword = Password }, Cancellation))
            .StatusCode.ShouldBe(HttpStatusCode.NotFound);
        var wrong = await owner.PostAsJsonAsync("social/unlink",
            new { accountId, currentPassword = "incorrect" }, Cancellation);
        wrong.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Body(await owner.GetAsync("social/accounts", Cancellation)))[0].GetProperty("accountId").GetGuid().ShouldBe(accountId);
        var unlink = await owner.PostAsJsonAsync("social/unlink",
            new { accountId, currentPassword = Password }, Cancellation);
        unlink.EnsureSuccessStatusCode();
        (await owner.GetAsync("social/accounts", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Complete(client, await Begin(client))).StatusCode.ShouldBe(HttpStatusCode.Conflict);
    }
}
