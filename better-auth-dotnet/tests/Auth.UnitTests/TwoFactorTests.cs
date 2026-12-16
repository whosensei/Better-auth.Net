using System.Text;
using Auth.Abstractions.Plugins;
using Microsoft.AspNetCore.DataProtection;
using Auth.TwoFactor;
using OtpNet;
using Shouldly;

namespace Auth.UnitTests;

public class TwoFactorTests
{
    [Fact]
    public void AuthenticatorMatchesRfc6238AndRejectsReusedSteps()
    {
        var secret = Base32Encoding.ToString(Encoding.ASCII.GetBytes("12345678901234567890"));
        var at = DateTimeOffset.FromUnixTimeSeconds(59);
        AuthenticatorCodes.Verify(secret, "287082", at, -1, new()).ShouldBe(1);
        AuthenticatorCodes.Verify(secret, "287082", at, 1, new()).ShouldBeNull();
        AuthenticatorCodes.Verify(secret, "287082", at.AddMinutes(2), -1, new()).ShouldBeNull();
        AuthenticatorCodes.Verify(secret, "abcdef", at, -1, new()).ShouldBeNull();
    }

    // RFC 6238 Appendix B SHA-1 vectors reduced to the configured six digits.
    [Theory]
    [InlineData(59L, "287082")]
    [InlineData(1111111109L, "081804")]
    [InlineData(1111111111L, "050471")]
    [InlineData(1234567890L, "005924")]
    [InlineData(2000000000L, "279037")]
    [InlineData(20000000000L, "353130")]
    public void AuthenticatorMatchesAllSha1ReferenceTimes(long seconds, string code)
    {
        var secret = Base32Encoding.ToString(Encoding.ASCII.GetBytes("12345678901234567890"));
        AuthenticatorCodes.Verify(secret, code, DateTimeOffset.FromUnixTimeSeconds(seconds), -1, new())
            .ShouldBe(seconds / 30);
    }

    [Fact]
    public void ACodeSharedByAdjacentStepsCannotBeReplayed()
    {
        var secret = Base32Encoding.ToString(Encoding.ASCII.GetBytes("12345678901234567890"));
        var now = DateTimeOffset.FromUnixTimeSeconds(910737L * 30);
        var policy = new TwoFactorPolicy();
        var code = AuthenticatorCodes.Generate(secret, now, policy);
        AuthenticatorCodes.Generate(secret, now.AddSeconds(30), policy).ShouldBe(code);
        var spent = AuthenticatorCodes.Verify(secret, code, now, -1, policy);
        spent.ShouldBe(910738);
        AuthenticatorCodes.Verify(secret, code, now.AddSeconds(60), spent!.Value, policy).ShouldBeNull();
    }

    [Fact]
    public void ProvisioningEncodesTenantAndAccount()
    {
        var secret = AuthenticatorCodes.GenerateSecret();
        var uri = AuthenticatorCodes.ProvisioningUri("Studio (tenant)", "user+one@example.test", secret, new());
        uri.ShouldStartWith("otpauth://totp/Studio%20%28tenant%29:user%2Bone%40example.test");
        AuthenticatorCodes.QrImage(uri).ShouldStartWith("data:image/png;base64,iVBOR");
    }

    [Fact]
    public void RecoveryIsSingleUse()
    {
        var recovery = new RecoveryCodes(new FactorProtection(new Auth.AspNetCore.PluginProtection(new EphemeralDataProtectionProvider())));
        var user = new PluginUser(Guid.NewGuid(), new(Guid.NewGuid(), "lee@example.test", "Lee",
            true, true, false, null, null), true, Guid.NewGuid(), Guid.NewGuid(), null);
        var state = new FactorState(user);
        var codes = recovery.Replace(state, 8);
        state.RecoveryHashes.ShouldNotContain(codes[0]);
        state.ProtectedRecoveryCodes.ShouldNotContain(codes[0]);
        recovery.Read(state).ShouldBe(codes);
        RecoveryCodes.Consume(state, codes[0].ToLowerInvariant()).ShouldBeTrue();
        recovery.Read(state).ShouldBe(codes[1..]);
        RecoveryCodes.Consume(state, codes[0]).ShouldBeFalse();
        RecoveryCodes.Consume(state, "").ShouldBeFalse();
        state.ProtectedRecoveryCodes[0] = "invalid";
        recovery.Read(state).ShouldBeNull();
    }

    [Theory]
    [InlineData("SHA1", 20, "94287082")]
    [InlineData("SHA256", 32, "46119246")]
    [InlineData("SHA512", 64, "90693936")]
    public void EightDigitTotpMatchesRfc6238(string algorithm, int length, string expected)
    {
        var policy = new TwoFactorPolicy { TotpAlgorithm = algorithm, TotpDigits = 8 };
        var bytes = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("1234567890", 7))[..length]);
        var secret = Base32Encoding.ToString(bytes);
        var at = DateTimeOffset.FromUnixTimeSeconds(59);
        AuthenticatorCodes.Generate(secret, at, policy).ShouldBe(expected);
        AuthenticatorCodes.Verify(secret, expected, at, -1, policy).ShouldBe(1);
    }

    [Fact]
    public void RejectsInvalidPolicy()
    {
        var policy = new TwoFactorPolicy();
        Should.Throw<InvalidOperationException>(() => (policy with { TotpDigits = 7 }).Validate());
        Should.Throw<InvalidOperationException>(() => (policy with { TotpPeriod = 0 }).Validate());
        Should.Throw<InvalidOperationException>(() => (policy with { TotpAlgorithm = "MD5" }).Validate());
        Should.Throw<InvalidOperationException>(() => (policy with { RecoveryCodeCount = 0 }).Validate());
        Should.Throw<InvalidOperationException>(() => (policy with { AttemptLimit = 0 }).Validate());
        Should.Throw<InvalidOperationException>(() => (policy with { ChallengeLifetime = TimeSpan.FromDays(1) }).Validate());
    }
}
