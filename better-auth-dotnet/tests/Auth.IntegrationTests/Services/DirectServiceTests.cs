using System.Net;
using Auth.Abstractions;
using Auth.Core.Credentials;
using Microsoft.Extensions.DependencyInjection;
using OtpNet;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed class DirectServiceTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Password = "direct-service-fixture";
    private readonly string slug = "direct-" + Guid.NewGuid().ToString("N");
    private readonly string email = Guid.NewGuid().ToString("N") + "@example.test";

    private IServiceScope Client(string? tenant = null)
    {
        var scope = fixture.Factory.Services.CreateScope();
        var context = scope.ServiceProvider.GetRequiredService<IAuthContext>();
        if (tenant == null) context.UsePlatform(IPAddress.Loopback);
        else context.UseTenant(tenant, IPAddress.Loopback);
        return scope;
    }

    private async Task<ITenantPolicyService> Prepare(IServiceProvider services)
    {
        var admin = services.GetRequiredService<IPlatformAuthService>();
        var login = await admin.SignInAsync(new("owner@example.test", "platform-test-password"), Ct);
        login.StatusCode.ShouldBe(200);
        var tenants = services.GetRequiredService<ITenantService>();
        (await tenants.CreateTenantAsync(new(slug, true), Ct)).StatusCode.ShouldBe(201);
        return services.GetRequiredService<ITenantPolicyService>();
    }

    [Fact]
    public async Task AdministratorDelegationRetainsActorAndRejectsRevokedPlatformSessions()
    {
        using var admin = Client();
        var users = admin.ServiceProvider.GetRequiredService<IUserService>();
        (await users.ListUsersAsync(slug, new(), Ct)).StatusCode.ShouldBe(401);
        await Prepare(admin.ServiceProvider);
        var user = (await users.CreateUserAsync(slug, new(email, Password, "Lee"), Ct)).Value.ShouldNotBeNull();
        var page = (await users.ListUsersAsync(slug, new(Search: "Lee", Limit: 1), Ct)).Value.ShouldNotBeNull();
        page.Users.Single().Id.ShouldBe(user.Id);
        var delegation = (await users.ImpersonateAsync(slug, user.Id, Ct)).Value.ShouldNotBeNull();
        var session = delegation.Session;
        session.ImpersonatedBy.ShouldNotBeNull();
        (await users.ListSessionsAsync(slug, user.Id, Ct)).Value!.Single().Id.ShouldBe(session.Id);
        (await users.RevokeSessionAsync(slug, user.Id, session.Id, Ct)).IsSuccess.ShouldBeTrue();
        (await users.GetImpersonationAsync(slug, Ct)).StatusCode.ShouldBe(404);
        (await users.ImpersonateAsync(slug, user.Id, Ct)).IsSuccess.ShouldBeTrue();
        (await users.StopImpersonationAsync(slug, Ct)).IsSuccess.ShouldBeTrue();
        var history = admin.ServiceProvider.GetRequiredService<IAuditService>();
        var result = (await history.SearchAsync(new(slug, UserId: user.Id), Ct)).Value.ShouldNotBeNull();
        result.Events.ShouldContain(e => e.Action == "user.impersonate" && e.AdminId == session.ImpersonatedBy && e.ResourceId == session.Id);
        result.Events.ShouldContain(e => e.Action == "impersonation.stop" && e.AdminId == session.ImpersonatedBy);
        (await users.ImpersonateAsync(slug, user.Id, Ct)).IsSuccess.ShouldBeTrue();
        (await admin.ServiceProvider.GetRequiredService<IPlatformAuthService>().SignOutAsync(Ct)).IsSuccess.ShouldBeTrue();
        (await users.GetImpersonationAsync(slug, Ct)).StatusCode.ShouldBe(401);
        (await admin.ServiceProvider.GetRequiredService<IPlatformAuthService>()
            .SignInAsync(new("owner@example.test", "platform-test-password"), Ct)).IsSuccess.ShouldBeTrue();
        (await users.ListSessionsAsync(slug, user.Id, Ct)).Value!.Count.ShouldBe(0);
    }

    [Fact]
    public async Task AccountLifecycleRetainsRedactedAuditHistory()
    {
        using var admin = Client();
        await Prepare(admin.ServiceProvider);
        using var client = Client(slug);
        var services = client.ServiceProvider;
        var user = (await services.GetRequiredService<IAuthService>().SignUpAsync(new(email, Password, "Lee"), Ct)).Value!.User!;
        var accounts = services.GetRequiredService<IAccountService>();
        var sessions = services.GetRequiredService<ISessionService>();
        var credentials = services.GetRequiredService<ICredentialManagement>();
        const string image = "https://example.test/profile.jpg";
        (await accounts.UpdateProfileAsync(new() { Image = image }, Ct)).IsSuccess.ShouldBeTrue();
        (await accounts.UpdateProfileAsync(new() { Name = "New name" }, Ct)).IsSuccess.ShouldBeTrue();
        (await sessions.GetSessionAsync(Ct)).Value!.User.Image.ShouldBe(image);
        (await accounts.UpdateProfileAsync(new() { Image = null }, Ct)).IsSuccess.ShouldBeTrue();
        (await sessions.GetSessionAsync(Ct)).Value!.User.Image.ShouldBeNull();
        (await credentials.SendVerificationEmailAsync(new(email), Ct)).IsSuccess.ShouldBeTrue();
        var verification = fixture.Inbox.Latest(slug, email, CredentialPurpose.VerifyEmail);
        (await credentials.VerifyEmailAsync(new(verification), Ct)).IsSuccess.ShouldBeTrue();
        (await accounts.RequestDeletionAsync(new(Password), Ct)).IsSuccess.ShouldBeTrue();
        var token = fixture.Inbox.Latest(slug, email, CredentialPurpose.DeleteAccount);
        (await accounts.ConfirmDeletionAsync(new(token), Ct)).IsSuccess.ShouldBeTrue();
        (await sessions.GetSessionAsync(Ct)).Value.ShouldBeNull();
        var history = admin.ServiceProvider.GetRequiredService<IAuditService>();
        var events = (await history.SearchAsync(new(slug, UserId: user.Id), Ct)).Value!.Events;
        foreach (var action in new[] { "profile.update", "account.deletion-request", "account.delete" })
            events.ShouldContain(e => e.Action == action && e.Outcome == "Success");
        var json = System.Text.Json.JsonSerializer.Serialize(events);
        foreach (var secret in new[] { email, token, image, Password, verification }) json.ShouldNotContain(secret);
    }

    [Fact]
    public async Task HistoryRequiresPlatformAccessAndSeparatesWorkspacesAndSecrets()
    {
        using var admin = Client();
        var history = admin.ServiceProvider.GetRequiredService<IAuditService>();
        (await history.SearchAsync(new(), Ct)).StatusCode.ShouldBe(401);
        await Prepare(admin.ServiceProvider);
        using var client = Client(slug);
        var services = client.ServiceProvider;
        (await services.GetRequiredService<IAuditService>().SearchAsync(new(), Ct)).StatusCode.ShouldBe(404);
        var auth = services.GetRequiredService<IAuthService>();
        var user = (await auth.SignUpAsync(new(email, Password, "Lee"), Ct)).Value!.User!;
        var password = "unique-new-password-for-audit";
        (await services.GetRequiredService<ICredentialManagement>()
            .ChangePasswordAsync(new(Password, password), Ct)).StatusCode.ShouldBe(200);
        (await auth.SignInAsync(new(email, Password), Ct)).StatusCode.ShouldBe(401);
        (await auth.SignInAsync(new(email, password), Ct)).StatusCode.ShouldBe(200);
        var offline = (await history.SearchAsync(new(Search: "platform.admin.create"), Ct)).Value!;
        offline.Events.ShouldContain(e => e.Source == "Offline" && e.ResourceId != null && e.AdminId == null);
        var page = (await history.SearchAsync(new(slug, UserId: user.Id), Ct)).Value.ShouldNotBeNull();
        page.Failed.ShouldBe(1);
        var logins = (await history.SearchAsync(new(slug, UserId: user.Id, SessionsOnly: true), Ct)).Value!;
        logins.Total.ShouldBe(2);
        logins.Events.ShouldAllBe(e => e.SessionIssued && e.Outcome == "Success");
        var policies = admin.ServiceProvider.GetRequiredService<ITenantPolicyService>();
        (await policies.UpdatePoliciesAsync(slug, new(Factors: new(0, false)), Ct)).IsSuccess.ShouldBeTrue();
        var change = (await history.SearchAsync(new(slug, Search: "tenant.policies"), Ct)).Value!.Events.Single();
        change.Details!.ShouldContain("TrustedDeviceMinutes");
        change.AdminId.ShouldNotBeNull();
        page.Events.ShouldContain(e => e.Action == "password.change" && e.Outcome == "Success");
        page.Events.ShouldAllBe(e => e.Tenant == slug && e.Source == "Native" && e.TraceId.Length == 32);
        var json = System.Text.Json.JsonSerializer.Serialize(page);
        json.ShouldNotContain(email);
        json.ShouldNotContain(Password);
        json.ShouldNotContain(password);
        (await history.SearchAsync(new("two", UserId: user.Id), Ct)).Value!.Total.ShouldBe(0);
        (await history.SearchAsync(new(slug, Outcome: "Failed", Search: "sign-in"), Ct)).Value!.Total.ShouldBe(1);
        (await history.SearchAsync(new(Days: 91), Ct)).StatusCode.ShouldBe(400);
        (await history.SearchAsync(new(Search: slug), Ct)).Value!.Events.ShouldContain(e =>
            e.Action == "tenant.create" && e.AdminId != null);
    }

    [Fact]
    public async Task CancelledCallDoesNotSignOutOrShareTheNativeSession()
    {
        using var owner = Client("one");
        using var other = Client("one");
        var auth = owner.ServiceProvider.GetRequiredService<IAuthService>();
        var sessions = owner.ServiceProvider.GetRequiredService<ISessionService>();
        (await auth.SignUpAsync(new(email, Password, "Lee"), Ct)).IsSuccess.ShouldBeTrue();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Should.ThrowAsync<OperationCanceledException>(() => auth.SignOutAsync(cancellation.Token));
        var independent = other.ServiceProvider.GetRequiredService<ISessionService>();
        (await independent.GetSessionAsync(Ct)).Value.ShouldBeNull();
        (await sessions.GetSessionAsync(Ct)).Value.ShouldNotBeNull().User.Email.ShouldBe(email);

        if (Environment.GetEnvironmentVariable("AUTH_MEASURE_READS") == "1")
        {
            var timer = System.Diagnostics.Stopwatch.StartNew();
            for (var i = 0; i < 30; i++)
                (await sessions.GetSessionAsync(Ct)).Value.ShouldNotBeNull().User.Email.ShouldBe(email);
            TestContext.Current.TestOutputHelper!.WriteLine($"Native session read mean {timer.Elapsed.TotalMilliseconds / 30:F3} ms");
        }
    }

    [Fact]
    public async Task DirectSocialFlowIsBoundToTheOriginatingClient()
    {
        using var client = Client("one");
        var social = client.ServiceProvider.GetRequiredService<ISocialLoginService>();
        (await social.ListProvidersAsync(Ct)).Value.ShouldNotBeNull().ShouldContain("google");
        var start = (await social.StartAsync(new("google"), Ct)).Value.ShouldNotBeNull();
        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri(start.Url).Query);
        var code = string.Join("|", query["nonce"].ToString(), query["code_challenge"].ToString(), email, "ok");
        var response = new SocialCallback(query["state"].ToString(), code);
        using var stranger = Client("one");
        (await stranger.ServiceProvider.GetRequiredService<ISocialLoginService>().CompleteAsync(response, Ct))
            .StatusCode.ShouldBe(401);
        (await social.CompleteAsync(response, Ct)).IsSuccess.ShouldBeTrue();
        var delegated = client.ServiceProvider.GetRequiredService<IProviderTokenService>();
        (await delegated.GetAccessTokenAsync(new("google"), Ct)).Value!.AccessToken.ShouldBe("google-test-first");
        var local = client.ServiceProvider.GetRequiredService<IApplicationTokenService>();
        var pair = (await local.ExchangeAsync(Ct)).Value.ShouldNotBeNull();
        (await delegated.RefreshAsync(new("google"), Ct)).Value!.AccessToken.ShouldBe("google-test-second");
        (await local.RefreshAsync(new(pair.RefreshToken), Ct)).IsSuccess.ShouldBeTrue();
        (await delegated.GetAccessTokenAsync(new("google"), Ct)).Value!.AccessToken.ShouldBe("google-test-second");
        (await social.CompleteAsync(response, Ct)).StatusCode.ShouldBe(401);
    }

    [Fact]
    public async Task DirectCallsRequireARealAdminSessionAndRespectTenantBoundaries()
    {
        using var platform = Client();
        var services = platform.ServiceProvider;
        var tenants = services.GetRequiredService<ITenantService>();
        (await tenants.GetTenantAsync("one", Ct)).StatusCode.ShouldBe(401);
        await Prepare(services);
        var invites = services.GetRequiredService<IInvitationService>();
        var sent = await invites.InviteUserAsync(slug, new(email, true, "supplier"), Ct);
        sent.Value.ShouldNotBeNull().Email.ShouldBe(email);
        var proof = fixture.Inbox.Latest(slug, email, CredentialPurpose.Invitation);
        using var other = Client("two");
        var accept = new AcceptInvitationRequest(proof, "Lee", Password);
        (await other.ServiceProvider.GetRequiredService<IInvitationService>().AcceptInvitationAsync(accept, Ct))
            .StatusCode.ShouldBe(400);
        using var workspace = Client(slug);
        var user = workspace.ServiceProvider;
        (await user.GetRequiredService<ITenantService>().GetTenantAsync(slug, Ct)).StatusCode.ShouldBe(404);
        Should.Throw<InvalidOperationException>(() => user.GetRequiredService<IAuthContext>().UsePlatform(IPAddress.Loopback));
        var accepted = await user.GetRequiredService<IInvitationService>().AcceptInvitationAsync(accept, Ct);
        var profile = accepted.Value.ShouldNotBeNull().User.ShouldNotBeNull();
        profile.ExternalType.ShouldBe("supplier");
        var sessions = user.GetRequiredService<ISessionService>();
        (await sessions.GetSessionAsync(Ct)).Value.ShouldNotBeNull().User.Id.ShouldBe(profile.Id);
        var users = services.GetRequiredService<IUserService>();
        (await users.SuspendUserAsync("two", profile.Id, new(), Ct)).StatusCode.ShouldBe(404);
        (await users.SuspendUserAsync(slug, profile.Id, new(), Ct)).Value.ShouldNotBeNull().Revoked.ShouldBe(1);
        (await sessions.GetSessionAsync(Ct)).Value.ShouldBeNull();
        await services.GetRequiredService<IPlatformAuthService>().SignOutAsync(Ct);
        (await tenants.GetTenantAsync(slug, Ct)).StatusCode.ShouldBe(401);
    }

    [Fact]
    public async Task SavedLimitsAndScreeningApplyAcrossScopesAndPreserveOtherGroups()
    {
        using var platform = Client();
        var policies = await Prepare(platform.ServiceProvider);
        var update = new PolicyUpdate(RateLimits: new(100, 2, 1, 90), Screening: new(true),
            Sessions: new(5, 10, 2));
        (await policies.UpdatePoliciesAsync(slug, update, Ct)).IsSuccess.ShouldBeTrue();
        var invalid = new PolicyUpdate(Sessions: new(60, 30, 1), Screening: new(false));
        (await policies.UpdatePoliciesAsync(slug, invalid, Ct)).StatusCode.ShouldBe(400);
        using var tenant = Client(slug);
        var services = tenant.ServiceProvider;
        var auth = services.GetRequiredService<IAuthService>();
        (await auth.SignUpAsync(new(email, TestPasswordRange.Compromised, "Lee"), Ct))
            .ErrorCode.ShouldBe("PASSWORD_COMPROMISED");
        (await auth.SignUpAsync(new(email, Password, "Lee"), Ct)).IsSuccess.ShouldBeTrue();
        var sessions = services.GetRequiredService<ISessionService>();
        (await sessions.GetSessionAsync(Ct)).Value.ShouldNotBeNull().Session.ExpiresAt.ShouldBe(fixture.Now.AddMinutes(5));
        var tokens = await services.GetRequiredService<IApplicationTokenService>().ExchangeAsync(Ct);
        tokens.Value.ShouldNotBeNull().ExpiresAt.ToUnixTimeSeconds().ShouldBe(fixture.Now.AddMinutes(2).ToUnixTimeSeconds());
        using var fresh = Client(slug);
        var throttled = await fresh.ServiceProvider.GetRequiredService<IAuthService>().SignUpAsync(new(email, Password, "Lee"), Ct);
        throttled.StatusCode.ShouldBe(429);
        throttled.RetryAfterSeconds.ShouldBe(90);
        var revised = await policies.UpdatePoliciesAsync(slug, new(RateLimits: new(1, 1, 1, 90)), Ct);
        revised.Value.ShouldNotBeNull().Sessions.ShouldBe(update.Sessions);
        (await sessions.GetSessionAsync(Ct)).StatusCode.ShouldBe(429);
        (await policies.UpdatePoliciesAsync(slug, new(RateLimits: new()), Ct)).IsSuccess.ShouldBeTrue();
        fixture.Advance(TimeSpan.FromMinutes(5));
        (await sessions.GetSessionAsync(Ct)).Value.ShouldBeNull();
    }

    [Fact]
    public async Task ServerFactorToolsReturnOnlyUnusedCodesToTheConfirmedOwner()
    {
        using var client = Client("one");
        var auth = client.ServiceProvider.GetRequiredService<IAuthService>();
        var factor = client.ServiceProvider.GetRequiredService<ITwoFactorService>();
        var server = client.ServiceProvider.GetRequiredService<ITwoFactorServerService>();
        (await server.ViewBackupCodesAsync(new(Password), Ct)).StatusCode.ShouldBe(401);
        (await server.GenerateTotpAsync(new("invalid"), Ct)).StatusCode.ShouldBe(400);
        (await auth.SignUpAsync(new(email, Password, "Sam"), Ct)).IsSuccess.ShouldBeTrue();
        var setup = (await factor.EnableAsync(new(Password), Ct)).Value.ShouldNotBeNull();
        var otp = (await server.GenerateTotpAsync(new(setup.Secret), Ct)).Value.ShouldNotBeNull();
        otp.Code.ShouldBe(new Totp(Base32Encoding.ToBytes(setup.Secret!)).ComputeTotp(fixture.Now.UtcDateTime));
        var enrollment = (await factor.VerifyAsync(new(setup.Challenge, otp.Code), Ct)).Value.ShouldNotBeNull();
        var codes = (await server.ViewBackupCodesAsync(new(Password), Ct)).Value!.RecoveryCodes;
        codes.ShouldBe(enrollment.RecoveryCodes);
        (await server.ViewBackupCodesAsync(new("wrong"), Ct)).StatusCode.ShouldBe(401);
        var next = (await factor.GenerateBackupCodesAsync(new(Password), Ct)).Value!.RecoveryCodes;
        next.ShouldNotContain(codes[0]);
        var challenge = (await factor.BeginVerificationAsync(Ct)).Value!.Challenge;
        (await factor.VerifyAsync(new(challenge, next[0]), Ct)).IsSuccess.ShouldBeTrue();
        (await server.ViewBackupCodesAsync(new(Password), Ct)).Value!.RecoveryCodes.ShouldBe(next[1..]);
        (await auth.SignOutAsync(Ct)).IsSuccess.ShouldBeTrue();
        (await server.ViewBackupCodesAsync(new(Password), Ct)).StatusCode.ShouldBe(401);
    }

    [Fact]
    public async Task DirectMfaUsesPersistedRecoveryAndDeviceSettings()
    {
        using var admin = Client();
        var policies = await Prepare(admin.ServiceProvider);
        (await policies.UpdateSettingsAsync(slug, new("public", true, RequireMfa: true,
            Factors: new(0, false)), Ct)).IsSuccess.ShouldBeTrue();
        using var client = Client(slug);
        var auth = client.ServiceProvider.GetRequiredService<IAuthService>();
        var factor = client.ServiceProvider.GetRequiredService<ITwoFactorService>();
        var setup = (await auth.SignUpAsync(new(email, Password, "Sam"), Ct)).Value.ShouldNotBeNull();
        setup.TwoFactorRequired.ShouldBeTrue();
        var otp = new Totp(Base32Encoding.ToBytes(setup.Secret!));
        var enrolled = await factor.VerifyAsync(new(setup.Challenge, otp.ComputeTotp(fixture.Now.UtcDateTime)), Ct);
        enrolled.Value.ShouldNotBeNull().RecoveryCodes.ShouldBeNull();
        await auth.SignOutAsync(Ct);
        var attempt = (await auth.SignInAsync(new(email, Password), Ct)).Value.ShouldNotBeNull();
        attempt.CanTrustDevice.ShouldBeFalse();
        attempt.CanRecover.ShouldBeFalse();
        (await policies.UpdatePoliciesAsync(slug, new(Factors: new(10, false)), Ct)).IsSuccess.ShouldBeTrue();
        fixture.Advance(TimeSpan.FromMinutes(1));
        var next = (await auth.SignInAsync(new(email, Password), Ct)).Value.ShouldNotBeNull();
        next.CanTrustDevice.ShouldBeTrue();
        (await factor.VerifyAsync(new(next.Challenge, otp.ComputeTotp(fixture.Now.UtcDateTime), true), Ct))
            .IsSuccess.ShouldBeTrue();
        await auth.SignOutAsync(Ct);
        (await auth.SignInAsync(new(email, Password), Ct)).Value.ShouldNotBeNull().User.ShouldNotBeNull();
        await auth.SignOutAsync(Ct);
        fixture.Advance(TimeSpan.FromMinutes(10));
        (await auth.SignInAsync(new(email, Password), Ct)).Value.ShouldNotBeNull().TwoFactorRequired.ShouldBeTrue();
    }
}
