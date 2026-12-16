using Auth.TwoFactor;
using Shouldly;

namespace Auth.UnitTests;

public class FactorMethodTests
{
    [Theory]
    [InlineData(true, true, true, true, "totp,otp")]
    [InlineData(true, true, false, true, "otp")]
    [InlineData(true, true, true, false, "totp")]
    [InlineData(true, false, true, true, "totp")]
    [InlineData(false, true, true, true, "otp")]
    [InlineData(false, false, true, true, "")]
    public void MethodsRequireTenantPermissionAndAccountEligibility(bool totp, bool email,
        bool enrolled, bool eligible, string expected)
    {
        var policy = new TwoFactorPolicy { AllowTotp = totp, AllowEmail = email, AllowRecoveryCodes = false };
        var methods = FactorMethods.Resolve(policy, enrolled, eligible, true);
        string.Join(",", methods.Names).ShouldBe(expected);
        methods.Recovery.ShouldBeFalse();
    }

    [Fact]
    public void RecoveryAloneCannotSatisfyMandatoryEnrollment()
    {
        var policy = new TwoFactorPolicy { Required = true, AllowTotp = false, AllowEmail = false };
        Should.Throw<InvalidOperationException>(policy.Validate);
        (policy with { AllowEmail = true }).Validate();
    }
}
