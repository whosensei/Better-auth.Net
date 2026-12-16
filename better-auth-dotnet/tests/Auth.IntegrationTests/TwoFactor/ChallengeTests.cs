using System.Net;
using System.Net.Http.Json;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class TwoFactorTests
{
    [Fact]
    public async Task RecoveryAndChallengeHaveOnlyOneWinner()
    {
        using var client = fixture.Client("one");
        var (_, codes, _) = await Enroll(client);
        var signIn = await Login(client);
        signIn.Headers.Contains("Set-Cookie").ShouldBeFalse();
        var challenge = await Body(signIn);
        var code = codes[0].GetString()!;
        var attempts = await Task.WhenAll(Verify(client, challenge, code), Verify(client, challenge, code));
        attempts.Count(r => r.IsSuccessStatusCode).ShouldBe(1);
        attempts.Count(r => r.StatusCode == HttpStatusCode.Unauthorized).ShouldBe(1);
        var fresh = await Body(await Login(client));
        (await Verify(client, fresh, code)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Verify(client, fresh, codes[1].GetString()!)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task SimultaneousFailuresCountTowardTheSameLimit()
    {
        using var client = fixture.Client("one");
        await Enroll(client);
        var challenge = await Body(await Login(client));
        var results = await Task.WhenAll(Enumerable.Range(0, 5)
            .Select(_ => Verify(client, challenge, "invalid")));
        results.Count(r => r.StatusCode == HttpStatusCode.TooManyRequests).ShouldBe(1);
        (await Login(client)).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
    }

    [Fact]
    public async Task AttemptBudgetSurvivesNewChallengesAndExpires()
    {
        using var client = fixture.Client("one");
        var (_, codes, _) = await Enroll(client);
        var expired = await Body(await Login(client));
        fixture.Advance(TimeSpan.FromMinutes(5));
        (await Verify(client, expired, codes[0].GetString()!)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        for (var i = 1; i <= 5; i++)
        {
            var challenge = await Body(await Login(client));
            var attempt = await Verify(client, challenge, "invalid");
            attempt.StatusCode.ShouldBe(i == 5 ? HttpStatusCode.TooManyRequests : HttpStatusCode.Unauthorized);
        }
        (await Login(client)).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        fixture.Advance(TimeSpan.FromMinutes(10));
        var next = await Body(await Login(client));
        (await Verify(client, next, codes[0].GetString()!)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task DeviceTrustEndsAtTheTenantDeadline()
    {
        using var client = fixture.Client("one");
        var (secret, _, _) = await Enroll(client);
        fixture.Advance(TimeSpan.FromSeconds(30));
        var challenge = await Body(await Login(client));
        var response = await Verify(client, challenge, CurrentCode(secret), true);
        using var device = fixture.Client("one");
        device.DefaultRequestHeaders.Add("Cookie", Cookie(response, "__Host-auth.trusted_device"));
        fixture.Advance(TimeSpan.FromDays(1));
        (await Body(await Login(device))).GetProperty("twoFactorRequired").GetBoolean().ShouldBeTrue();
    }

    [Fact]
    public async Task TotpStepsAndTrustedCookiesAreTenantAndUserBound()
    {
        using var client = fixture.Client("one");
        var (secret, _, _) = await Enroll(client);
        var challenge = await Body(await Login(client));
        (await Verify(client, challenge, CurrentCode(secret))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        fixture.Advance(TimeSpan.FromSeconds(30));
        var completed = await Verify(client, challenge, CurrentCode(secret), true);
        completed.EnsureSuccessStatusCode();
        var remembered = Cookie(completed, "__Host-auth.trusted_device");
        using var device = fixture.Client("one");
        device.DefaultRequestHeaders.Add("Cookie", remembered);
        var trusted = await Login(device);
        Cookie(trusted).ShouldNotBeNullOrEmpty();

        using var other = fixture.Client("two");
        await Enroll(other);
        using var foreign = fixture.Client("two");
        foreign.DefaultRequestHeaders.Add("Cookie", remembered);
        var foreignChallenge = await Body(await Login(foreign));
        foreignChallenge.GetProperty("operation").GetString().ShouldBe("sign-in");

        using var active = fixture.Client("one");
        active.DefaultRequestHeaders.Add("Cookie", Cookie(trusted));
        (await active.PostAsync("two-factor/forget-devices", null, Cancellation)).EnsureSuccessStatusCode();
        (await Login(device)).Headers.Contains("Set-Cookie").ShouldBeFalse();
    }
}
