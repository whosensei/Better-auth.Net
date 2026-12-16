using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Credentials;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class CredentialTests
{
    [Fact]
    public async Task ResetIsSingleUseUnderContentionAndRevokesOnlyTargetTenant()
    {
        using var one = fixture.Client("one");
        using var two = fixture.Client("two");
        await Register(one);
        await Register(two);
        var token = await RequestReset(one);
        var reset = new { token, newPassword = Changed };
        (await Post(two, "reset-password", reset)).ShouldBe(HttpStatusCode.BadRequest);
        (await Post(one, "verify-email", reset)).ShouldBe(HttpStatusCode.BadRequest);
        (await Post(one, "reset-password", reset with { newPassword = "short" })).ShouldBe(HttpStatusCode.BadRequest);
        var results = await Task.WhenAll(Post(one, "reset-password", reset), Post(one, "reset-password", reset));
        results.Count(status => status == HttpStatusCode.OK).ShouldBe(1);
        results.Count(status => status == HttpStatusCode.BadRequest).ShouldBe(1);
        (await one.GetStringAsync("get-session", Cancellation)).ShouldBe("null");
        (await two.GetStringAsync("get-session", Cancellation)).ShouldContain(email);
        (await Post(one, "sign-in/email", new { email, password = Password })).ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(one, "sign-in/email", new { email, password = Changed })).ShouldBe(HttpStatusCode.OK);
        (await Post(two, "sign-in/email", new { email, password = Password })).ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task RecoveryHandlesUnknownAddressesFailedDeliveryAndExpiration()
    {
        using var client = fixture.Client("one");
        var before = fixture.Inbox.Messages.Count;
        (await Post(client, "request-password-reset", new { email })).ShouldBe(HttpStatusCode.OK);
        fixture.Inbox.Messages.Count.ShouldBe(before);
        await Register(client);
        fixture.Inbox.FailDelivery = true;
        string failed;
        try { failed = await RequestReset(client); }
        finally { fixture.Inbox.FailDelivery = false; }
        (await Post(client, "reset-password", new { token = failed, newPassword = Changed })).ShouldBe(HttpStatusCode.BadRequest);
        var token = await RequestReset(client);
        fixture.Advance(TimeSpan.FromMinutes(30));
        (await Post(client, "reset-password", new { token, newPassword = Changed })).ShouldBe(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task ReplacementInvalidatesOnlyThePreviousCodeForThatPurpose()
    {
        using var client = fixture.Client("one");
        await Register(client);
        var first = await RequestReset(client);
        var second = await RequestReset(client);
        second.ShouldNotBe(first);
        var expired = new { token = first, newPassword = Changed };
        (await Post(client, "reset-password", expired)).ShouldBe(HttpStatusCode.BadRequest);
        (await Post(client, "reset-password", expired with { token = second })).ShouldBe(HttpStatusCode.OK);
    }
}
