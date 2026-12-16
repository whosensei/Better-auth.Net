using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Credentials;
using Auth.TwoFactor;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class TwoFactorTests
{
    [Fact]
    public async Task EmailOnlyTenantVerifiesMailboxBeforeMandatoryEnrollment()
    {
        using var client = fixture.Client("mail");
        var registration = await Body(await Login(client, true));
        registration.GetProperty("verificationRequired").GetBoolean().ShouldBeTrue();
        (await Login(client)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        await VerifyAddress(client, "mail");
        var setup = await Body(await Login(client));
        setup.GetProperty("twoFactorMethods").Deserialize<string[]>().ShouldBe(new[] { "otp" });
        setup.GetProperty("secret").ValueKind.ShouldBe(JsonValueKind.Null);
        var code = fixture.Inbox.Latest("mail", email, CredentialPurpose.TwoFactor);
        var result = await Body(await Prove(client, setup, "email", code));
        result.TryGetProperty("recoveryCodes", out _).ShouldBeFalse();
        fixture.Advance(TimeSpan.FromSeconds(31));
        var next = await Body(await Login(client));
        next.GetProperty("canRecover").GetBoolean().ShouldBeFalse();
        (await Prove(client, next, "otp", fixture.Inbox.Latest("mail", email, CredentialPurpose.TwoFactor)))
            .EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task VerifiedAddressCannotOverrideAuthenticatorOnlyTenant()
    {
        using var client = fixture.Client("two");
        await EnrollVerifiedAuthenticator(client, "two");
        var pending = await Body(await Login(client));
        pending.GetProperty("twoFactorMethods").Deserialize<string[]>().ShouldBe(new[] { "totp" });
        (await SendOtp(client, pending)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task DisablingEmailInvalidatesDeviceTrustFromAnEmailProof()
    {
        using var client = fixture.Client("one");
        await EnrollVerifiedAuthenticator(client);
        var pending = await Body(await Login(client));
        (await SendOtp(client, pending)).EnsureSuccessStatusCode();
        var code = fixture.Inbox.Latest("one", email, CredentialPurpose.TwoFactor);
        var result = await client.PostAsJsonAsync("two-factor/verify-otp", new
        {
            challenge = pending.GetProperty("challenge"), method = "otp", code, trustDevice = true
        }, Cancellation);
        using var device = fixture.Client("one");
        device.DefaultRequestHeaders.Add("Cookie", Cookie(result, "__Host-auth.trusted_device"));
        Cookie(await Login(device)).ShouldNotBeNullOrEmpty();
        try
        {
            fixture.FactorPolicyForOne = new TwoFactorPolicy { DeviceLifetime = TimeSpan.FromDays(1) };
            var fresh = await Body(await Login(device));
            fresh.GetProperty("twoFactorMethods").Deserialize<string[]>().ShouldBe(new[] { "totp" });
        }
        finally { fixture.FactorPolicyForOne = null; }
    }

    [Fact]
    public async Task TighteningPolicyRejectsAlreadyIssuedCodes()
    {
        using var client = fixture.Client("one");
        var secret = await EnrollVerifiedAuthenticator(client);
        var pending = await Body(await Login(client));
        (await SendOtp(client, pending)).EnsureSuccessStatusCode();
        var code = fixture.Inbox.Latest("one", email, CredentialPurpose.TwoFactor);
        try
        {
            fixture.FactorPolicyForOne = new TwoFactorPolicy { AllowEmail = false };
            (await Prove(client, pending, "otp", code)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            fixture.FactorPolicyForOne = new TwoFactorPolicy { AllowTotp = false, AllowEmail = true };
            (await Prove(client, pending, "totp", CurrentCode(secret))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }
        finally { fixture.FactorPolicyForOne = null; }
    }

    [Fact]
    public async Task CompletingSetupViaEmailDiscardsUnconfirmedAuthenticator()
    {
        using var client = fixture.Client("one");
        await Register(client);
        var methods = await Body(await client.GetAsync("two-factor/methods", Cancellation));
        methods.GetProperty("twoFactorMethods").Deserialize<string[]>().ShouldBe(new[] { "totp" });
        await client.PostAsJsonAsync("send-verification-email", new { email }, Cancellation);
        await VerifyAddress(client, "one");
        var setup = await Body(await Setup(client));
        (await SendOtp(client, setup)).EnsureSuccessStatusCode();
        var code = fixture.Inbox.Latest("one", email, CredentialPurpose.TwoFactor);
        (await Prove(client, setup, "otp", code)).EnsureSuccessStatusCode();
        fixture.Advance(TimeSpan.FromSeconds(31));
        var signIn = await Body(await Login(client));
        signIn.GetProperty("twoFactorMethods").Deserialize<string[]>().ShouldBe(new[] { "otp" });
        var secret = setup.GetProperty("secret").GetString()!;
        (await Prove(client, signIn, "totp", CurrentCode(secret))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
