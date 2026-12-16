using Auth.Core.Credentials;
using Shouldly;

namespace Auth.UnitTests;

public class CredentialPolicyTests
{
    [Theory]
    [InlineData(7, false)]
    [InlineData(8, true)]
    [InlineData(128, true)]
    [InlineData(129, false)]
    public void PasswordBoundaries(int length, bool expected) =>
        CredentialPolicy.AcceptsPassword(new string('a', length)).ShouldBe(expected);

    [Theory]
    [InlineData(CredentialPurpose.VerifyEmail, 60)]
    [InlineData(CredentialPurpose.ChangeEmail, 60)]
    [InlineData(CredentialPurpose.ResetPassword, 30)]
    public void ExpiryDependsOnPurpose(CredentialPurpose purpose, int minutes)
    {
        var now = DateTimeOffset.UnixEpoch;
        new CredentialPolicy().ExpiresAt(purpose, now).ShouldBe(now.AddMinutes(minutes));
    }

    [Fact]
    public void TenantCanCustomizeAndMustUsePositiveLifetimes()
    {
        var now = DateTimeOffset.UnixEpoch;
        var policy = new CredentialPolicy { ResetLifetime = TimeSpan.FromMinutes(5), VerificationLifetime = TimeSpan.Zero };
        policy.ExpiresAt(CredentialPurpose.ResetPassword, now).ShouldBe(now.AddMinutes(5));
        Should.Throw<InvalidOperationException>(() => policy.ExpiresAt(CredentialPurpose.VerifyEmail, now));
    }
}
