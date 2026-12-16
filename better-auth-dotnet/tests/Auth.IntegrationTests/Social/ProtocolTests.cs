using System.Net;
using System.Net.Http.Json;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class SocialTests
{
    [Theory]
    [InlineData("expired", 401)]
    [InlineData("signature", 401)]
    [InlineData("nonce", 401)]
    [InlineData("issuer", 401)]
    [InlineData("audience", 401)]
    [InlineData("directory", 401)]
    [InlineData("missing", 401)]
    [InlineData("offline", 502)]
    public async Task RejectsInvalidProviderResponse(string scenario, int status)
    {
        using var client = fixture.Client("one");
        var flow = await Begin(client, "microsoft", scenario: scenario);
        var result = await Complete(client, flow);
        ((int)result.StatusCode).ShouldBe(status);
        result.Headers.Contains("Set-Cookie").ShouldBeFalse();
    }

    [Fact]
    public async Task StateRequiresTheOriginalBrowserAndIsSingleUse()
    {
        using var client = fixture.Client("one");
        var first = await Begin(client);
        var second = await Begin(client);
        (await Complete(client, first with { Cookie = second.Cookie })).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var results = await Task.WhenAll(Complete(client, first), Complete(client, first));
        results.Count(r => r.IsSuccessStatusCode).ShouldBe(1);
        fixture.Advance(TimeSpan.FromMinutes(5));
        (await Complete(client, second)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ProviderPolicyIsRecheckedAtMfaCompletion()
    {
        using var client = fixture.Client("social");
        var setup = await Body(await Complete(client, await Begin(client)));
        var challenge = setup.GetProperty("challenge").GetString();
        var secret = setup.GetProperty("secret").GetString()!;
        var code = new OtpNet.Totp(OtpNet.Base32Encoding.ToBytes(secret)).ComputeTotp(fixture.Now.UtcDateTime);
        fixture.DisableSocial = true;
        try
        {
            (await client.PostAsJsonAsync("two-factor/verify-totp", new { challenge, code }, Cancellation))
                .StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }
        finally { fixture.DisableSocial = false; }
    }

    [Fact]
    public async Task ProviderAndRegistrationRestrictionsApply()
    {
        using var client = fixture.Client("closed");
        (await Complete(client, await Begin(client))).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        using var disabled = fixture.Client("short");
        (await disabled.GetFromJsonAsync<string[]>("social/providers", Cancellation))!.ShouldBeEmpty();
        (await disabled.PostAsJsonAsync("social/start", new { provider = "google" }, Cancellation))
            .StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task DeliveryFailureDoesNotCreateAnAccount()
    {
        using var client = fixture.Client("one");
        fixture.Inbox.FailDelivery = true;
        try
        {
            (await Complete(client, await Begin(client, "microsoft"))).StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        }
        finally { fixture.Inbox.FailDelivery = false; }
        (await Complete(client, await Begin(client))).EnsureSuccessStatusCode();
    }
}
