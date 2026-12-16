using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Credentials;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class TwoFactorTests
{
    private static Task<HttpResponseMessage> SendOtp(HttpClient client, JsonElement pending) =>
        client.PostAsJsonAsync("two-factor/send-otp", new { challenge = pending.GetProperty("challenge") }, Cancellation);

    private static Task<HttpResponseMessage> Prove(HttpClient client, JsonElement pending, string method, string code) =>
        client.PostAsJsonAsync(method == "totp" ? "two-factor/verify-totp" : "two-factor/verify-otp", new { challenge = pending.GetProperty("challenge"), method, code }, Cancellation);

    private async Task VerifyAddress(HttpClient client, string slug)
    {
        var token = fixture.Inbox.Latest(slug, email, CredentialPurpose.VerifyEmail);
        (await client.PostAsJsonAsync("verify-email", new { token }, Cancellation)).EnsureSuccessStatusCode();
    }

    private async Task<string> EnrollVerifiedAuthenticator(HttpClient client, string slug = "one")
    {
        await Register(client);
        await client.PostAsJsonAsync("send-verification-email", new { email }, Cancellation);
        await VerifyAddress(client, slug);
        var setup = await Body(await Setup(client));
        var secret = setup.GetProperty("secret").GetString()!;
        (await Verify(client, setup, CurrentCode(secret))).EnsureSuccessStatusCode();
        fixture.Advance(TimeSpan.FromSeconds(30));
        return secret;
    }

    [Fact]
    public async Task EitherProofCanFinishTheSameChallengeOnlyOnce()
    {
        using var client = fixture.Client("one");
        var secret = await EnrollVerifiedAuthenticator(client);
        var pending = await Body(await Login(client));
        pending.GetProperty("twoFactorMethods").Deserialize<string[]>().ShouldBe(new[] { "totp", "otp" });
        fixture.Inbox.Messages.Any(m => m.Recipient == email && m.Purpose == CredentialPurpose.TwoFactor).ShouldBeFalse();

        using var foreign = fixture.Client("two");
        (await SendOtp(foreign, pending)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var sends = await Task.WhenAll(SendOtp(client, pending), SendOtp(client, pending));
        sends.Count(r => r.IsSuccessStatusCode).ShouldBe(1);
        sends.Count(r => r.StatusCode == HttpStatusCode.TooManyRequests).ShouldBe(1);
        var code = fixture.Inbox.Latest("one", email, CredentialPurpose.TwoFactor);
        (await Prove(client, pending, "otp", code)).EnsureSuccessStatusCode();
        (await Prove(client, pending, "totp", CurrentCode(secret))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await SendOtp(client, pending)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        fixture.Advance(TimeSpan.FromSeconds(31));
        var again = await Body(await Login(client));
        (await SendOtp(client, again)).EnsureSuccessStatusCode();
        var next = fixture.Inbox.Latest("one", email, CredentialPurpose.TwoFactor);
        (await Prove(client, again, "totp", CurrentCode(secret))).EnsureSuccessStatusCode();
        (await Prove(client, again, "otp", next)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task MethodChangesCannotExtendExpiryOrResetTheAttemptLimit()
    {
        using var client = fixture.Client("one");
        await EnrollVerifiedAuthenticator(client);
        var pending = await Body(await Login(client));
        fixture.Advance(TimeSpan.FromMinutes(4));
        var sent = await Body(await SendOtp(client, pending));
        sent.GetProperty("expiresAt").GetDateTimeOffset().ShouldBe(pending.GetProperty("expiresAt").GetDateTimeOffset());
        fixture.Advance(TimeSpan.FromMinutes(1));
        (await SendOtp(client, pending)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);

        var fresh = await Body(await Login(client));
        for (var i = 0; i < 5; i++)
        {
            if (i == 2) (await SendOtp(client, fresh)).EnsureSuccessStatusCode();
            var response = await Prove(client, fresh, i % 2 == 0 ? "otp" : "totp", "invalid");
            response.StatusCode.ShouldBe(i == 4 ? HttpStatusCode.TooManyRequests : HttpStatusCode.Unauthorized);
        }
        (await Login(client)).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
    }

    [Fact]
    public async Task ResendReplacesThePreviousEmailCode()
    {
        using var client = fixture.Client("one");
        await EnrollVerifiedAuthenticator(client);
        var pending = await Body(await Login(client));
        (await SendOtp(client, pending)).EnsureSuccessStatusCode();
        var old = fixture.Inbox.Latest("one", email, CredentialPurpose.TwoFactor);
        fixture.Advance(TimeSpan.FromSeconds(30));
        (await SendOtp(client, pending)).EnsureSuccessStatusCode();
        var current = fixture.Inbox.Latest("one", email, CredentialPurpose.TwoFactor);
        (await Prove(client, pending, "otp", old)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Prove(client, pending, "otp", current)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task ProviderFailureLeavesTheAuthenticatorUsable()
    {
        using var client = fixture.Client("one");
        var secret = await EnrollVerifiedAuthenticator(client);
        var pending = await Body(await Login(client));
        fixture.Inbox.FailDelivery = true;
        try { (await SendOtp(client, pending)).StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable); }
        finally { fixture.Inbox.FailDelivery = false; }
        (await Verify(client, pending, CurrentCode(secret))).EnsureSuccessStatusCode();
    }
}
