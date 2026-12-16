using System.Net;
using Auth.AspNetCore;
using Auth.Core.Credentials;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class SecurityTests
{
    private static async Task ExpectExpired(HttpResponseMessage result)
    {
        result.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        result.Headers.Contains("Set-Cookie").ShouldBeFalse();
        (await result.Content.ReadAsStringAsync(Cancel)).ShouldContain("PASSWORD_EXPIRED");
    }

    [Fact]
    public async Task ExpirationIsTenantScopedAndResetStartsANewLifetime()
    {
        using var tenant = fixture.Client("restricted");
        using var other = fixture.Client("two");
        await Register(tenant);
        await Register(other);
        fixture.Advance(TimeSpan.FromMinutes(59));
        (await Login(tenant)).EnsureSuccessStatusCode();
        fixture.Advance(TimeSpan.FromMinutes(1));
        (await Login(tenant, "wrong")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        await ExpectExpired(await Login(tenant));
        (await Login(other)).EnsureSuccessStatusCode();
        (await Post(tenant, "request-password-reset", new { email })).EnsureSuccessStatusCode();
        var token = fixture.Inbox.Latest("restricted", email, CredentialPurpose.ResetPassword);
        var reuse = await Post(tenant, "reset-password", new { token, newPassword = Password });
        (await reuse.Content.ReadAsStringAsync(Cancel)).ShouldContain("PASSWORD_REUSED");
        var newPassword = Guid.NewGuid().ToString();
        (await Post(tenant, "reset-password", new { token, newPassword })).EnsureSuccessStatusCode();
        (await Login(tenant, newPassword)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task ExistingSessionCanOnlyUseExpiredPasswordForRotation()
    {
        using var client = fixture.Client("restricted");
        await Register(client);
        fixture.Advance(TimeSpan.FromHours(1));
        await ExpectExpired(await Post(client, "two-factor/enable", new { currentPassword = Password }));
        var change = new { currentPassword = Password, newPassword = Password };
        (await Post(client, "change-password", change)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        var next = Guid.NewGuid().ToString();
        (await Post(client, "change-password", change with { newPassword = next })).EnsureSuccessStatusCode();
        (await Login(client, next)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task PlatformAdministratorCanRotateOffline()
    {
        using var scope = fixture.Factory.Services.CreateScope();
        await scope.ServiceProvider.CreatePlatformAdminAsync(email, Password, Cancel);
        using var admin = fixture.Client("admin");
        const string path = "/api/platform/sign-in/email";
        fixture.Advance(TimeSpan.FromDays(365));
        await ExpectExpired(await Post(admin, path, Registration(Password)));
        var next = Guid.NewGuid().ToString();
        await scope.ServiceProvider.ResetPlatformPasswordAsync(email, next, Cancel);
        (await Post(admin, path, Registration(Password))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(admin, path, Registration(next))).EnsureSuccessStatusCode();
    }
}
