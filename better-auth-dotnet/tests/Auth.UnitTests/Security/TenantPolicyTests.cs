using Auth.Abstractions;
using Auth.AspNetCore;
using Shouldly;

namespace Auth.UnitTests;

public class TenantPolicyTests
{
    [Fact]
    public void CredentialAndTokenRecordsRedactDiagnosticOutput()
    {
        const string secret = "test-value-never-log";
        object[] records =
        [
            new SignInRequest("user@example.test", secret), new SignUpRequest(null, secret, null),
            new SignInOutcome(Secret: secret), new SocialCallback(secret, secret), new AuthResult<string>(200, secret),
            new StartSocialLogin("google", CurrentPassword: secret), new SocialRedirect(secret),
            new ChangePasswordRequest(secret, secret), new ChangeEmailRequest(secret, null),
            new ConfirmEmailRequest(secret), new ResetPasswordRequest(secret, secret),
            new VerifyChallengeRequest(secret, secret), new SendOtpRequest(secret), new SetupRequest(secret),
            new AcceptInvitationRequest(secret, null, secret), new CreateTenantUserRequest(null, secret, null),
            new RefreshTokenRequest(secret), new TokenPair("Bearer", secret, secret, default, default)
        ];
        foreach (var record in records)
            record.ToString()!.ShouldNotContain(secret);
    }

    [Fact]
    public void SessionOverridesRequireCoherentDurationsOrCompleteInheritance()
    {
        static bool Valid(SessionLimits limits) => PolicyValidation.Accepts(new(Sessions: limits), false, false, false);
        Valid(new()).ShouldBeTrue();
        Valid(new(20, 60, 5)).ShouldBeTrue();
        Valid(new(20, 60, 5, true, 4)).ShouldBeTrue();
        Valid(new(20, 60, 5, true, 20)).ShouldBeFalse();
        Valid(new(20, 60, 5, false, 0)).ShouldBeFalse();
        Valid(new(20)).ShouldBeFalse();
        Valid(new(20, 10, 5)).ShouldBeFalse();
        Valid(new(20, 60, 25)).ShouldBeFalse();
        Valid(new(20, 525601, 5)).ShouldBeFalse();
    }

    [Fact]
    public void EachPolicyRequiresItsPluginAndValidBounds()
    {
        var security = new PolicyUpdate(Screening: new(true), RateLimits: new(10, 2, 1, 60));
        PolicyValidation.Accepts(security, false, true, true).ShouldBeFalse();
        PolicyValidation.Accepts(security, true, false, false).ShouldBeTrue();
        PolicyValidation.Accepts(new(RateLimits: new(0)), true, true, true).ShouldBeFalse();
        PolicyValidation.Accepts(new(RateLimits: new(RequestWindowSeconds: 2592001)), true, true, true).ShouldBeFalse();
        PolicyValidation.Accepts(new(Factors: new(0, false)), true, false, true).ShouldBeFalse();
        PolicyValidation.Accepts(new(Factors: new(-1, false)), true, true, true).ShouldBeFalse();
        PolicyValidation.Accepts(new(Factors: new(0, false)), false, true, false).ShouldBeTrue();
    }
}
