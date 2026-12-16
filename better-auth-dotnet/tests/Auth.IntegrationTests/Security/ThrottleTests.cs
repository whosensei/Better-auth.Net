using System.Net;
using Auth.Core.Credentials;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class SecurityTests
{
    [Fact]
    public async Task ClientAndRouteWindowsIgnoreSpoofedHeadersAndResetAtDeadline()
    {
        using var tenant = fixture.Client("limited");
        using var other = fixture.Client("one");
        (await Login(tenant)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        tenant.DefaultRequestHeaders.Add("X-Forwarded-For", "192.0.2.1");
        (await Login(tenant)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var limited = await Login(tenant);
        limited.StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        limited.Headers.RetryAfter!.Delta.ShouldBe(TimeSpan.FromMinutes(1));
        (await tenant.GetAsync("options", Cancel)).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        (await other.GetAsync("options", Cancel)).EnsureSuccessStatusCode();
        fixture.Advance(TimeSpan.FromMinutes(1));
        (await tenant.GetAsync("options", Cancel)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task ConcurrentPasswordFailuresAreAtomicAndIsolatedByTenant()
    {
        using var tenant = fixture.Client("restricted");
        using var other = fixture.Client("two");
        await Register(tenant);
        await Register(other);
        var attempts = await Task.WhenAll(Enumerable.Range(0, 7).Select(_ => Login(tenant, "wrong")));
        attempts.Count(r => r.StatusCode == HttpStatusCode.Unauthorized).ShouldBe(3);
        attempts.Count(r => r.StatusCode == HttpStatusCode.TooManyRequests).ShouldBe(4);
        using var fresh = fixture.Client("restricted");
        var locked = await Post(fresh, "sign-in/email", new { email = email.ToUpperInvariant(), password = Password });
        locked.StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        locked.Headers.RetryAfter!.Delta.ShouldBe(TimeSpan.FromMinutes(5));
        (await Login(other)).EnsureSuccessStatusCode();
        fixture.Advance(TimeSpan.FromMinutes(5));
        (await Login(fresh)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task ConfirmationAndSignInShareFailuresAndSuccessClearsThem()
    {
        using var tenant = fixture.Client("restricted");
        await Register(tenant);
        for (var i = 0; i < 2; i++)
            (await Login(tenant, "wrong")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Login(tenant)).EnsureSuccessStatusCode();
        var input = new { currentPassword = "wrong", newPassword = Password };
        for (var i = 0; i < 3; i++)
            (await Post(tenant, "change-password", input)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(tenant, "two-factor/enable", new { currentPassword = Password }))
            .StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        (await Login(tenant)).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);

        (await Post(tenant, "request-password-reset", new { email })).EnsureSuccessStatusCode();
        var token = fixture.Inbox.Latest("restricted", email, CredentialPurpose.ResetPassword);
        var newPassword = Guid.NewGuid().ToString();
        (await Post(tenant, "reset-password", new { token, newPassword })).EnsureSuccessStatusCode();
        (await Login(tenant, newPassword)).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task DeliveryLimitAlsoAppliesToUnknownAddresses()
    {
        using var client = fixture.Client("one");
        for (var i = 0; i < 3; i++)
            (await Post(client, "request-password-reset", new { email })).EnsureSuccessStatusCode();
        (await Post(client, "request-password-reset", new { email = email.ToUpperInvariant() }))
            .StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        (await Post(client, "send-verification-email", new { email })).EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task PlatformHasAnIndependentPasswordBudget()
    {
        const string signIn = "/api/platform/sign-in/email";
        using var admin = fixture.Client("admin");
        using var tenant = fixture.Client("one");
        for (var i = 0; i < 5; i++)
            (await Post(admin, signIn, Registration("incorrect-test-password"))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Post(admin, signIn, Registration(Password))).StatusCode.ShouldBe(HttpStatusCode.TooManyRequests);
        await Register(tenant);
        (await Login(tenant)).EnsureSuccessStatusCode();
    }
}
