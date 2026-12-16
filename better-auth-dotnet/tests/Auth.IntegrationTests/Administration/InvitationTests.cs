using System.Net;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class AdministrationTests
{
    [Fact]
    public async Task ProvisioningAndInvitationRejectCommonPasswordsWithoutConsumingInvitation()
    {
        using var admin = await CreateTenant();
        using var tenant = fixture.Client(slug);
        var weak = new { name = "Uma", email, password = "Password123!" };
        var rejected = await Post(admin, Target + "/users", weak);
        rejected.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await rejected.Content.ReadAsStringAsync(Cancellation)).ShouldContain("PASSWORD_COMPROMISED");
        (await Post(admin, Invitations, new { email })).EnsureSuccessStatusCode();
        var token = Latest;
        var acceptance = await Post(tenant, "invitations/accept", new { token, weak.name, weak.password });
        (await acceptance.Content.ReadAsStringAsync(Cancellation)).ShouldContain("PASSWORD_COMPROMISED");
        (await Accept(tenant, token)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task TenantAndClassificationComeFromTheSingleUseInvitation()
    {
        using var admin = await CreateTenant();
        using var tenant = fixture.Client(slug);
        using var other = fixture.Client("two");
        (await Post(tenant, "sign-up/email", Registration)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        var payload = new { email, isExternal = true, externalType = "supplier" };
        var invite = await Body(await Post(admin, Invitations, payload));
        var id = invite.GetProperty("id").GetGuid();
        var token = Latest;
        invite.GetRawText().ShouldNotContain(token);
        (await Post(admin, Invitations, payload)).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await Accept(other, token)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Post(admin, $"{Root}/two/invitations/{id}/revoke")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        var attempts = await Task.WhenAll(Accept(tenant, token), Accept(tenant, token));
        var user = (await Body(attempts.Single(r => r.IsSuccessStatusCode))).GetProperty("user");
        user.GetProperty("email").GetString().ShouldBe(email);
        user.GetProperty("externalType").GetString().ShouldBe("supplier");
        user.GetProperty("emailVerified").GetBoolean().ShouldBeTrue();
        (await Accept(tenant, token)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var listed = await Body(await admin.GetAsync(Invitations, Cancellation));
        listed[0].GetProperty("status").GetString().ShouldBe("accepted");
        listed.GetRawText().ShouldNotContain(token);
    }

    [Fact]
    public async Task ResendExpiryAndRevocationAreEnforced()
    {
        using var admin = await CreateTenant();
        using var tenant = fixture.Client(slug);
        var invite = await Body(await Post(admin, Invitations, new { email }));
        var path = $"{Invitations}/{invite.GetProperty("id").GetGuid()}";
        var first = Latest;
        (await Post(admin, path + "/resend")).EnsureSuccessStatusCode();
        (await Accept(tenant, first)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var replacement = Latest;
        replacement.ShouldNotBe(first);
        (await Post(admin, path + "/revoke")).EnsureSuccessStatusCode();
        (await Accept(tenant, replacement)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Post(admin, path + "/resend")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Post(admin, Invitations, new { email })).EnsureSuccessStatusCode();
        fixture.Advance(TimeSpan.FromHours(48));
        (await Accept(tenant, Latest)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task PublicRegistrationCannotBypassAnInvitationAndMfa()
    {
        using var admin = await CreateTenant("public");
        using var tenant = fixture.Client(slug);
        (await Post(admin, Target + "/settings", new { registrationMode = "public", allowPassword = true,
            requireMfa = true, allowTotp = true, allowEmailOtp = false })).EnsureSuccessStatusCode();
        (await Post(admin, Invitations, new { email, isExternal = true, externalType = "invited" })).EnsureSuccessStatusCode();
        (await Post(tenant, "sign-up/email", Registration)).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        var response = await Accept(tenant, Latest);
        response.Headers.Contains("Set-Cookie").ShouldBeFalse();
        (await Body(response)).GetProperty("operation").GetString().ShouldBe("enroll");
        (await Post(tenant, "application-tokens/exchange")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task InvalidRolesAndFailedDeliveryNeverGrantAccess()
    {
        using var admin = await CreateTenant();
        (await Post(admin, Invitations, new { email, isExternal = true, externalType = "superadmin" }))
            .StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        fixture.Inbox.FailDelivery = true;
        try { (await Post(admin, Invitations, new { email })).StatusCode.ShouldBe(HttpStatusCode.ServiceUnavailable); }
        finally { fixture.Inbox.FailDelivery = false; }
        (await Post(admin, Invitations, new { email })).EnsureSuccessStatusCode();
        var token = Latest;
        (await Post(admin, Target + "/settings", new { registrationMode = "admin-only", allowPassword = true }))
            .EnsureSuccessStatusCode();
        (await Post(admin, Invitations, new { email })).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Post(admin, Target + "/settings", new { registrationMode = "invitation-only", allowPassword = true }))
            .EnsureSuccessStatusCode();
        using var tenant = fixture.Client(slug);
        (await Accept(tenant, token)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }
}
