using System.Net;
using Auth.TwoFactor;
using OtpNet;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class TwoFactorTests
{
    [Fact]
    public async Task AccountOptOutPreservesPerChallengeCap()
    {
        using var client = fixture.Client("one");
        var (_, codes, _) = await Enroll(client);
        try
        {
            fixture.FactorPolicyForOne = new TwoFactorPolicy
            {
                AccountLockoutEnabled = false, AttemptLimit = 1, ChallengeAttemptLimit = 2
            };
            var challenge = await Body(await Login(client));
            var invalid = new string('x', 32);
            (await Verify(client, challenge, invalid)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await Verify(client, challenge, invalid)).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
            (await Verify(client, challenge, codes[0].GetString()!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await Verify(client, await Body(await Login(client)), codes[0].GetString()!)).EnsureSuccessStatusCode();
        }
        finally { fixture.FactorPolicyForOne = null; }
    }

    [Fact]
    public async Task MixedProofFailuresResetOnlyAfterSuccess()
    {
        using var client = fixture.Client("one");
        var secret = await EnrollVerifiedAuthenticator(client);
        try
        {
            fixture.FactorPolicyForOne = new TwoFactorPolicy { AllowEmail = true, AttemptLimit = 3 };
            var challenge = await Body(await Login(client));
            (await Verify(client, challenge, "bad")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await Verify(client, challenge, new string('x', 32))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await Verify(client, challenge, CurrentCode(secret))).EnsureSuccessStatusCode();
            challenge = await Body(await Login(client));
            (await SendOtp(client, challenge)).EnsureSuccessStatusCode();
            (await Prove(client, challenge, "otp", "bad")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await Verify(client, challenge, new string('x', 32))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await Verify(client, challenge, "bad")).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
            (await Login(client)).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        }
        finally { fixture.FactorPolicyForOne = null; }
    }

    [Fact]
    public async Task PreviousSha256StepHasOneWinnerAcrossSessionsAndChallenges()
    {
        using var client = fixture.Client("one");
        await Register(client);
        try
        {
            fixture.FactorPolicyForOne = new TwoFactorPolicy { TotpAlgorithm = "SHA256", TotpDigits = 8 };
            var setup = await Body(await Setup(client));
            var key = Base32Encoding.ToBytes(setup.GetProperty("secret").GetString()!);
            var totp = new Totp(key, 30, OtpHashMode.Sha256, 8);
            (await Verify(client, setup, totp.ComputeTotp(fixture.Now.UtcDateTime))).EnsureSuccessStatusCode();
            fixture.Advance(TimeSpan.FromSeconds(60));
            var previous = totp.ComputeTotp(fixture.Now.UtcDateTime);
            fixture.Advance(TimeSpan.FromSeconds(30));
            var challenge = await Body(await Login(client));
            var attempts = await Task.WhenAll(Verify(client, challenge, previous), Verify(client, challenge, previous));
            attempts.Count(a => a.IsSuccessStatusCode).ShouldBe(1);
            attempts.Count(a => a.StatusCode == HttpStatusCode.Unauthorized).ShouldBe(1);
            (await Verify(client, await Body(await Login(client)), previous)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }
        finally { fixture.FactorPolicyForOne = null; }
    }
}
