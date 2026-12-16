using Auth.Core.Credentials;

namespace Auth.IntegrationTests;

public partial class SecurityTests
{
    [Fact]
    public async Task TenantCanRequireRemoteScreeningOrALocalCorpus()
    {
        using var remote = fixture.Client("screening");
        using var local = fixture.Client("restricted");
        await ExpectCode(await Post(remote, "sign-up/email", Registration(TestPasswordRange.Offline)),
            "PASSWORD_CHECK_UNAVAILABLE");
        await ExpectCode(await Post(remote, "sign-up/email", Registration(TestPasswordRange.Compromised)),
            "PASSWORD_COMPROMISED");
        await ExpectCode(await Post(local, "sign-up/email", Registration(TestPasswordRange.Custom)),
            "PASSWORD_COMPROMISED");
        (await Post(local, "sign-up/email", Registration(TestPasswordRange.Compromised))).EnsureSuccessStatusCode();
        await Register(remote);
    }

    [Fact]
    public async Task RejectionPreservesPasswordAndDoesNotConsumeResetToken()
    {
        using var client = fixture.Client("screening");
        await Register(client);
        await ExpectCode(await Post(client, "change-password",
            new { currentPassword = Password, newPassword = TestPasswordRange.Compromised }), "PASSWORD_COMPROMISED");
        (await Login(client)).EnsureSuccessStatusCode();
        (await Post(client, "request-password-reset", new { email })).EnsureSuccessStatusCode();
        var token = fixture.Inbox.Latest("screening", email, CredentialPurpose.ResetPassword);
        await ExpectCode(await Post(client, "reset-password", new { token, newPassword = TestPasswordRange.Offline }),
            "PASSWORD_CHECK_UNAVAILABLE");
        await ExpectCode(await Post(client, "reset-password", new { token, newPassword = "Password123!" }),
            "PASSWORD_COMPROMISED");
        var newPassword = Guid.NewGuid().ToString();
        (await Post(client, "reset-password", new { token, newPassword })).EnsureSuccessStatusCode();
        (await Login(client, newPassword)).EnsureSuccessStatusCode();
    }
}
