using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.TwoFactor;
using Auth.Core.Credentials;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class TwoFactorTests
{
    [Fact]
    public async Task SetupRequiresOriginalLiveSessionAndServerHelpersHaveNoRoutes()
    {
        using var client = fixture.Client("one");
        await Register(client);
        var setup = await Body(await Setup(client));
        var token = setup.GetProperty("challenge").GetString();
        var secret = setup.GetProperty("secret").GetString()!;
        var proof = new { currentPassword = Password };
        foreach (var path in new[] { "view-backup-codes", "generate-totp", "verify" })
            (await client.PostAsJsonAsync("two-factor/" + path, proof, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        var uri = await Body(await client.PostAsJsonAsync("two-factor/get-totp-uri", proof, Cancellation));
        uri.GetProperty("totpUri").GetString().ShouldBe(setup.GetProperty("totpUri").GetString());
        uri.GetProperty("totpUri").GetString()!.ShouldContain(secret);
        (await client.PostAsJsonAsync("two-factor/generate-backup-codes", proof, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        using var other = fixture.Client("one");
        other.DefaultRequestHeaders.Add("Cookie", Cookie(await Login(other)));
        (await Verify(other, setup, CurrentCode(secret))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.PostAsync("sign-out", null, Cancellation)).EnsureSuccessStatusCode();
        (await client.PostAsJsonAsync("two-factor/verify-totp", new { challenge = token, code = CurrentCode(secret) }, Cancellation))
            .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.PostAsJsonAsync("two-factor/get-totp-uri", proof, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task RegenerationInvalidatesOldCodesAndSessionlessProofConsumesOne()
    {
        using var client = fixture.Client("one");
        var (secret, prior, cookie) = await Enroll(client);
        using var owner = fixture.Client("one");
        owner.DefaultRequestHeaders.Add("Cookie", cookie);
        var proof = new { currentPassword = Password };
        const string generate = "two-factor/generate-backup-codes";
        const string get = "two-factor/get-totp-uri";
        using var foreign = fixture.Client("two");
        foreign.DefaultRequestHeaders.Add("Cookie", cookie);
        foreach (var route in new[] { generate, get })
        {
            (await foreign.PostAsJsonAsync(route, proof, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await owner.PostAsJsonAsync(route, new { currentPassword = "incorrect" }, Cancellation))
                .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }
        var uri = await Body(await owner.PostAsJsonAsync(get, proof, Cancellation));
        uri.GetProperty("totpUri").GetString()!.ShouldContain(secret);
        var replacement = (await Body(await owner.PostAsJsonAsync(generate, proof, Cancellation))).GetProperty("recoveryCodes");
        replacement.GetArrayLength().ShouldBe(8);
        var pending = await Body(await Login(client));
        (await Verify(client, pending, prior[0].GetString()!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var challenge = pending.GetProperty("challenge").GetString();
        var code = replacement[0].GetString();
        var result = await client.PostAsJsonAsync("two-factor/verify-backup-code", new { challenge, code, disableSession = true }, Cancellation);
        result.EnsureSuccessStatusCode();
        result.Headers.Contains("Set-Cookie").ShouldBeFalse();
        (await client.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Verify(client, await Body(await Login(client)), code!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        fixture.Advance(TimeSpan.FromSeconds(31));
        var step = await Body(await owner.PostAsync("two-factor/challenge", null, Cancellation));
        var valid = await owner.PostAsJsonAsync("two-factor/verify-totp", new {
            challenge = step.GetProperty("challenge"), code = CurrentCode(secret) }, Cancellation);
        valid.EnsureSuccessStatusCode();
        valid.Headers.Contains("Set-Cookie").ShouldBeFalse();
        (await Verify(owner, step, CurrentCode(secret))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await owner.GetAsync("/account", Cancellation)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task ExpiredEmailProofCanBeReplacedWithinTheSameChallenge()
    {
        using var client = fixture.Client("one");
        await EnrollVerifiedAuthenticator(client);
        try
        {
            fixture.FactorPolicyForOne = new TwoFactorPolicy { AllowEmail = true, EmailDigits = 8 };
            var pending = await Body(await Login(client));
            (await SendOtp(client, pending)).EnsureSuccessStatusCode();
            var old = fixture.Inbox.Latest("one", email, CredentialPurpose.TwoFactor);
            old.Length.ShouldBe(8);
            fixture.Advance(TimeSpan.FromMinutes(3));
            (await Prove(client, pending, "otp", old)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await SendOtp(client, pending)).EnsureSuccessStatusCode();
            var next = fixture.Inbox.Latest("one", email, CredentialPurpose.TwoFactor);
            (await Prove(client, pending, "otp", next)).EnsureSuccessStatusCode();
        }
        finally { fixture.FactorPolicyForOne = null; }
    }

    [Fact]
    public async Task PolicyChecksAndAttemptCapsApplyToActiveSessions()
    {
        using var client = fixture.Client("one");
        var (_, codes, cookie) = await Enroll(client);
        using var owner = fixture.Client("one");
        owner.DefaultRequestHeaders.Add("Cookie", cookie);
        try
        {
            fixture.FactorPolicyForOne = new TwoFactorPolicy { AllowRecoveryCodes = false, ChallengeAttemptLimit = 2 };
            var result = await owner.PostAsJsonAsync("two-factor/generate-backup-codes", new { currentPassword = Password }, Cancellation);
            result.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
            var step = await Body(await owner.PostAsync("two-factor/challenge", null, Cancellation));
            (await Verify(owner, step, codes[0].GetString()!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await Verify(owner, step, "bad")).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
            (await Verify(owner, step, "bad")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await Login(client)).EnsureSuccessStatusCode();
        }
        finally { fixture.FactorPolicyForOne = null; }
    }
}
