using System.Net;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class AdministrationTests
{
    [Fact]
    public async Task DirectoryEditsAndPasswordReplacementRespectTenantAndInvalidateAccess()
    {
        using var admin = await CreateTenant();
        using var client = fixture.Client(slug);
        var user = await Body(await Post(admin, Target + "/users", Registration));
        var id = user.GetProperty("id").GetGuid();
        var path = Target + "/users/" + id;
        (await client.GetAsync(path, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await admin.GetAsync(Root + "/two/users/" + id, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await admin.GetAsync(Target + "/users?sort=passwordHash", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await admin.GetAsync(Target + "/users?limit=101", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Post(admin, path + "/update", new { name = "  " })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Post(admin, path + "/update", new { passwordHash = "x" })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Post(admin, path + "/update", new { name = "Rowan", emailVerified = true, image = "https://example.test/a" })).EnsureSuccessStatusCode();
        var page = await Body(await admin.GetAsync(Target + "/users?search=Row&verified=true&external=false&twoFactor=false&suspended=false&limit=1&sort=name&descending=true", Cancellation));
        page.GetProperty("total").GetInt32().ShouldBe(1);
        page.GetProperty("users")[0].GetProperty("name").GetString().ShouldBe("Rowan");
        var details = await Body(await admin.GetAsync(path, Cancellation));
        details.GetProperty("image").GetString().ShouldBe("https://example.test/a");
        details.GetRawText().ShouldNotContain("passwordHash");
        client.DefaultRequestHeaders.Add("Cookie", Cookie(await Post(client, "sign-in/email", Registration)));
        (await Post(admin, path + "/set-password", new { password = "weak" })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var password = "strong-replacement-passphrase";
        (await Post(admin, path + "/set-password", new { password })).EnsureSuccessStatusCode();
        (await client.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(client, "sign-in/email", Registration)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(client, "sign-in/email", new { email, password })).EnsureSuccessStatusCode();
        (await Post(admin, path + "/update", new { email = "new-" + email, removeImage = true })).EnsureSuccessStatusCode();
        (await Body(await admin.GetAsync(path, Cancellation))).GetProperty("emailVerified").GetBoolean().ShouldBeFalse();
        (await Post(admin, path + "/delete")).EnsureSuccessStatusCode();
        (await admin.GetAsync(path, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Post(admin, path + "/delete")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task TimedSuspensionAndSingleSessionRevocation()
    {
        using var admin = await CreateTenant();
        using var first = fixture.Client(slug);
        using var second = fixture.Client(slug);
        var user = await Body(await Post(admin, Target + "/users", Registration));
        var path = Target + "/users/" + user.GetProperty("id").GetGuid();
        first.DefaultRequestHeaders.Add("Cookie", Cookie(await Post(first, "sign-in/email", Registration)));
        second.DefaultRequestHeaders.Add("Cookie", Cookie(await Post(second, "sign-in/email", Registration)));
        var sessions = await Body(await admin.GetAsync(path + "/sessions", Cancellation));
        sessions.GetArrayLength().ShouldBe(2);
        sessions.GetRawText().ShouldNotContain("tokenHash");
        var active = await Body(await first.GetAsync("get-session", Cancellation));
        var sid = active.GetProperty("session").GetProperty("id").GetGuid();
        var revoke = path + "/sessions/" + sid + "/revoke";
        (await Post(admin, Target + "/users/" + Guid.NewGuid() + "/sessions/" + sid + "/revoke")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Post(admin, revoke)).EnsureSuccessStatusCode();
        (await Post(admin, revoke)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await first.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await second.GetAsync("/account", Cancellation)).EnsureSuccessStatusCode();
        (await Post(admin, path + "/suspend", new { durationSeconds = 60 })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await Post(admin, path + "/suspend", new { durationSeconds = 60, reason = "Manual review" })).EnsureSuccessStatusCode();
        var details = await Body(await admin.GetAsync(path, Cancellation));
        details.GetProperty("suspensionReason").GetString().ShouldBe("Manual review");
        (await Post(second, "sign-in/email", Registration)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        fixture.Advance(TimeSpan.FromSeconds(61));
        (await Body(await admin.GetAsync(path, Cancellation))).GetProperty("suspended").GetBoolean().ShouldBeFalse();
        (await second.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(second, "sign-in/email", Registration)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task DelegationIsBoundToPlatformLoginTenantAndOptedInApplicationRoutes()
    {
        using var admin = await CreateTenant();
        using var other = fixture.Client("admin");
        var login = await Post(other, "/api/platform/sign-in/email", new { email = "owner@example.test", password = "platform-test-password" });
        other.DefaultRequestHeaders.Add("Cookie", Cookie(login));
        var user = await Body(await Post(admin, Target + "/users", Registration));
        var path = Target + "/users/" + user.GetProperty("id").GetGuid();
        var current = Target + "/users/impersonation";
        var app = Target + "/support";
        (await admin.GetAsync(app, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var session = await Body(await Post(admin, path + "/impersonate"));
        var actor = session.GetProperty("session").GetProperty("impersonatedBy").GetGuid();
        (await Post(admin, path + "/impersonate")).StatusCode.ShouldBe(HttpStatusCode.Conflict);
        (await admin.GetAsync(current, Cancellation)).EnsureSuccessStatusCode();
        (await other.GetAsync(app, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await admin.GetAsync(Root + "/two/support", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await admin.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var view = await Body(await admin.GetAsync(app, Cancellation));
        view.GetProperty("actor").GetGuid().ShouldBe(actor);
        view.GetProperty("name").GetString().ShouldBe("Uma");
        (await Post(other, current + "/stop")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await Post(admin, current + "/stop")).EnsureSuccessStatusCode();
        (await admin.GetAsync(app, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(admin, path + "/impersonate")).EnsureSuccessStatusCode();
        fixture.Advance(TimeSpan.FromMinutes(16));
        (await admin.GetAsync(app, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(admin, path + "/impersonate")).EnsureSuccessStatusCode();
        (await Post(admin, path + "/suspend")).EnsureSuccessStatusCode();
        (await Post(admin, path + "/impersonate")).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await admin.GetAsync(app, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
