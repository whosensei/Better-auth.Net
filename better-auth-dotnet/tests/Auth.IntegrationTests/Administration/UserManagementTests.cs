using System.Net;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class AdministrationTests
{
    [Fact]
    public async Task SuspensionRevokesSessionsAndJwtOnlyForTheTargetUser()
    {
        using var admin = await CreateTenant("admin-only");
        using var tenant = fixture.Client(slug);
        using var other = fixture.Client("two");
        var user = await Body(await Post(admin, Target + "/users", Registration));
        var id = user.GetProperty("id").GetGuid();
        var path = $"{Target}/users/{id}";
        other.DefaultRequestHeaders.Add("Cookie", Cookie(await Post(other, "sign-up/email", Registration)));
        tenant.DefaultRequestHeaders.Add("Cookie", Cookie(await Post(tenant, "sign-in/email", Registration)));
        var pair = await Body(await Post(tenant, "application-tokens/exchange"));
        using var bearer = fixture.Client(slug);
        bearer.DefaultRequestHeaders.Authorization = new("Bearer", pair.GetProperty("accessToken").GetString());
        (await bearer.GetAsync("/account", Cancellation)).EnsureSuccessStatusCode();
        (await Post(admin, $"{Root}/two/users/{id}/suspend")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Post(admin, path + "/suspend")).EnsureSuccessStatusCode();
        (await Post(tenant, "sign-in/email", Registration)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await tenant.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await bearer.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await other.GetAsync("/account", Cancellation)).EnsureSuccessStatusCode();
        var list = await Body(await admin.GetAsync(Target + "/users?email=" + email, Cancellation));
        list.GetProperty("users")[0].GetProperty("suspended").GetBoolean().ShouldBeTrue();
        list.GetRawText().ShouldNotContain("passwordHash");
        (await Post(admin, path + "/reactivate")).EnsureSuccessStatusCode();
        (await tenant.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        tenant.DefaultRequestHeaders.Clear();
        tenant.DefaultRequestHeaders.Add("Cookie", Cookie(await Post(tenant, "sign-in/email", Registration)));
        var result = await Body(await Post(admin, path + "/revoke-sessions"));
        result.GetProperty("revoked").GetInt32().ShouldBe(1);
        (await tenant.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task TenantSuspensionBlocksSessionsAndReactivationRequiresNewLogin()
    {
        using var admin = await CreateTenant("public");
        using var tenant = fixture.Client(slug);
        tenant.DefaultRequestHeaders.Add("Cookie", Cookie(await Post(tenant, "sign-up/email", Registration)));
        (await Post(admin, Target + "/suspend")).EnsureSuccessStatusCode();
        (await Post(tenant, "sign-in/email", Registration)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await admin.GetAsync(Target + "/users", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Body(await admin.GetAsync(Target, Cancellation))).GetProperty("active").GetBoolean().ShouldBeFalse();
        (await Post(admin, Target + "/reactivate")).EnsureSuccessStatusCode();
        (await tenant.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(tenant, "sign-in/email", Registration)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task SettingsRequireAdminHostAndRejectUnusablePolicies()
    {
        using var admin = await CreateTenant();
        using var anonymous = fixture.Client("admin");
        using var tenant = fixture.Client(slug);
        (await anonymous.GetAsync(Root, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await tenant.GetAsync(Target, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await admin.GetAsync(Root, Cancellation)).EnsureSuccessStatusCode();
        var settings = new { registrationMode = "invitation-only", allowPassword = false, googleEnabled = false,
            microsoftEnabled = false, requireMfa = true, allowTotp = false, allowEmailOtp = false };
        (await Post(admin, Target + "/settings", settings)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Post(admin, Target + "/settings", settings with { googleEnabled = true })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Post(admin, Target + "/settings", settings with { microsoftEnabled = true, allowTotp = true }))
            .EnsureSuccessStatusCode();
        (await Post(tenant, "sign-in/email", Registration)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Post(tenant, "social/start", new { provider = "google" })).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Post(tenant, "social/start", new { provider = "microsoft" })).EnsureSuccessStatusCode();
    }
}
