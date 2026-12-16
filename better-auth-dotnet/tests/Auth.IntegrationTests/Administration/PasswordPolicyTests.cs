using System.Net;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class AdministrationTests
{
    [Fact]
    public async Task SavedPolicyAppliesToExistingUsersInOnlyTheSelectedWorkspace()
    {
        using var admin = await CreateTenant("public");
        using var client = fixture.Client(slug);
        using var other = fixture.Client("two");
        foreach (var workspace in new[] { client, other })
            (await Post(workspace, "sign-up/email", Registration)).EnsureSuccessStatusCode();

        var path = Target + "/settings";
        var settings = new { registrationMode = "public", allowPassword = true };
        var policy = new { passwordLifetimeSeconds = 86400, failureLimit = 2, failureWindowMinutes = 3, lockDurationMinutes = 7 };
        var update = new { settings.registrationMode, settings.allowPassword, passwordPolicy = policy };
        using var anonymous = fixture.Client("admin");
        (await Post(anonymous, path, update)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(client, path, update)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        foreach (var invalid in new[] { policy with { failureLimit = 0 }, policy with { passwordLifetimeSeconds = -1 },
                     policy with { failureWindowMinutes = 0 }, policy with { lockDurationMinutes = 43201 } })
            (await Post(admin, path, update with { passwordPolicy = invalid })).StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        fixture.Advance(TimeSpan.FromDays(2));
        using var refreshed = fixture.Client("admin");
        var login = await Post(refreshed, "/api/platform/sign-in/email",
            new { email = "owner@example.test", password = "platform-test-password" });
        refreshed.DefaultRequestHeaders.Add("Cookie", Cookie(login));
        (await Post(refreshed, path, update)).EnsureSuccessStatusCode();
        (await Post(refreshed, path, settings)).EnsureSuccessStatusCode();
        var read = await Body(await refreshed.GetAsync(Target, Cancellation));
        var saved = read.GetProperty("passwordPolicy");
        saved.GetProperty("failureLimit").GetInt32().ShouldBe(2);
        saved.GetProperty("passwordLifetimeSeconds").GetInt32().ShouldBe(86400);
        const string signIn = "sign-in/email";
        (await Post(client, signIn, Registration)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await Post(other, signIn, Registration)).EnsureSuccessStatusCode();
        for (var i = 0; i < 2; i++)
            (await Post(client, signIn, new { email, password = "invalid-password" })).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var locked = await Post(client, signIn, Registration);
        locked.StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        locked.Headers.RetryAfter!.Delta.ShouldBe(TimeSpan.FromMinutes(7));
        (await Post(other, signIn, Registration)).EnsureSuccessStatusCode();
    }
}
