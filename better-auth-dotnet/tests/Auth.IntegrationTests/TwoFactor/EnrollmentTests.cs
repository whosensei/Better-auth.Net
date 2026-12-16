using System.Net;
using System.Net.Http.Json;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class TwoFactorTests
{
    [Fact]
    public async Task RequiringMfaRejectsExistingPasswordSessionsAndTokensOnlyInThatTenant()
    {
        using var client = fixture.Client("one");
        using var other = fixture.Client("two");
        await Register(client);
        await Register(other);
        var tokens = await Body(await client.PostAsync("application-tokens/exchange", null, Cancellation));
        using var bearer = fixture.Client("one");
        bearer.DefaultRequestHeaders.Authorization = new("Bearer", tokens.GetProperty("accessToken").GetString());
        (await bearer.GetAsync("/account", Cancellation)).EnsureSuccessStatusCode();
        fixture.RequireFactorForOne = true;
        try
        {
            (await client.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await bearer.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            var refreshToken = tokens.GetProperty("refreshToken").GetString();
            var refresh = await client.PostAsJsonAsync("application-tokens/refresh", new { refreshToken }, Cancellation);
            refresh.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await other.GetAsync("/account", Cancellation)).EnsureSuccessStatusCode();
            (await Body(await Login(client))).GetProperty("operation").GetString().ShouldBe("enroll");
        }
        finally { fixture.RequireFactorForOne = false; }
    }

    [Fact]
    public async Task MandatoryEnrollmentPrecedesSessionsAndJwtExchange()
    {
        using var tenant = fixture.Client("mandatory");
        var response = await Login(tenant, true);
        response.Headers.Contains("Set-Cookie").ShouldBeFalse();
        var setup = await Body(response);
        setup.GetProperty("operation").GetString().ShouldBe("enroll");
        setup.GetProperty("qrCode").GetString()!.ShouldStartWith("data:image/png;base64,");
        (await tenant.PostAsync("application-tokens/exchange", null, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var secret = setup.GetProperty("secret").GetString()!;
        var enrolled = await Verify(tenant, setup, CurrentCode(secret));
        enrolled.EnsureSuccessStatusCode();
        tenant.DefaultRequestHeaders.Add("Cookie", Cookie(enrolled));
        (await Setup(tenant, disable: true)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        var jwt = await Body(await tenant.PostAsync("application-tokens/exchange", null, Cancellation));
        jwt.GetProperty("accessToken").GetString().ShouldNotBeNullOrEmpty();
        using var other = fixture.Client("two");
        await Register(other);
        (await other.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task OptionalEnrollmentRevokesExistingAccessAndDisableRequiresFreshProof()
    {
        using var tenant = fixture.Client("one");
        (await Setup(tenant)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var (_, codes, session) = await Enroll(tenant);
        (await tenant.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        using var active = fixture.Client("one");
        active.DefaultRequestHeaders.Add("Cookie", session);
        (await Setup(active)).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        var disable = await Body(await Setup(active, disable: true));
        (await Verify(active, disable, "invalid")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var result = await Body(await Verify(active, disable, codes[0].GetString()!));
        result.GetProperty("user").GetProperty("twoFactorEnabled").GetBoolean().ShouldBeFalse();
        (await active.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        Cookie(await Login(tenant)).ShouldNotBeNullOrEmpty();
    }

    [Fact]
    public async Task EmailCodesRequireVerifiedAddressesAndRespectTenantSettings()
    {
        using var client = fixture.Client("one");
        await Register(client);
        (await Setup(client, "email")).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        await client.PostAsJsonAsync("send-verification-email", new { email }, Cancellation);
        var token = fixture.Inbox.Latest("one", email, Auth.Core.Credentials.CredentialPurpose.VerifyEmail);
        (await client.PostAsJsonAsync("verify-email", new { token }, Cancellation)).EnsureSuccessStatusCode();
        fixture.Inbox.FailDelivery = true;
        try
        {
            (await Setup(client, "email")).StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable);
        }
        finally { fixture.Inbox.FailDelivery = false; }

        var enrollment = await Body(await Setup(client, "email"));
        var code = fixture.Inbox.Latest("one", email, Auth.Core.Credentials.CredentialPurpose.TwoFactor);
        code.Length.ShouldBe(6);
        (await Verify(client, enrollment, code)).EnsureSuccessStatusCode();
        (await Login(client)).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        fixture.Advance(TimeSpan.FromSeconds(31));
        var challenge = await Body(await Login(client));
        var next = fixture.Inbox.Latest("one", email, Auth.Core.Credentials.CredentialPurpose.TwoFactor);
        using var foreign = fixture.Client("two");
        (await Verify(foreign, challenge, next)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Verify(client, challenge, next)).EnsureSuccessStatusCode();
        (await Verify(client, challenge, next)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
