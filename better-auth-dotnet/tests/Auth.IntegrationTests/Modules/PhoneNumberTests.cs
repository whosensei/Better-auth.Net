using System.Data.Common;
using System.Net;
using System.Net.Http.Json;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.Passwordless;
using Auth.SqlServer;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed class PhoneNumberTests : IClassFixture<AuthFixture>, IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private readonly AuthFixture fixture;
    private readonly WebApplicationFactory<Program> factory;
    private readonly System.Collections.Concurrent.ConcurrentQueue<PhoneMessage> sms = new();
    private bool failSms;

    public PhoneNumberTests(AuthFixture fixture)
    {
        this.fixture = fixture;
        factory = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
        {
            services.AddPhoneNumber(o =>
            {
                o.ForTenant = (_, slug) => slug == "short" ? null :
                    new(SignUpOnVerification: slug != "restricted", AllowedAttempts: slug == "screening" ? 0 : 3,
                        ResendSeconds: 0);
                o.SendOtp = (message, _) =>
                {
                    sms.Enqueue(message);
                    if (failSms) throw new InvalidOperationException();
                    return Task.CompletedTask;
                };
            });
        }));
    }

    public void Dispose() => factory.Dispose();

    private IServiceScope Scope(string slug = "one")
    {
        var scope = factory.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant(slug, IPAddress.Loopback);
        return scope;
    }

    private HttpClient Client() => factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://one.example.test/api/auth/"), HandleCookies = false
    });

    private static IPhoneNumberService Phone(IServiceScope scope) =>
        scope.ServiceProvider.GetRequiredService<IPhoneNumberService>();

    private async Task<string> SendPhone(IPhoneNumberService phone, string number, bool reset = false)
    {
        var result = reset ? await phone.RequestPasswordResetAsync(new(number), Ct) : await phone.SendOtpAsync(new(number), Ct);
        result.StatusCode.ShouldBe(200);
        return sms.Last(m => m.PhoneNumber == number && m.PasswordReset == reset).Code;
    }

    [Fact]
    public async Task PhoneRegistrationResetAndPasswordLoginRespectSessionsAndPurposes()
    {
        using var scope = Scope();
        var phone = Phone(scope);
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
        const string number = "+12025550101";
        const string password = "phone-account-password";
        (await phone.RequestPasswordResetAsync(new(number), Ct)).StatusCode.ShouldBe(200);
        sms.Any(m => m.PhoneNumber == number).ShouldBeFalse();
        var code = await SendPhone(phone, number);
        var registration = await phone.VerifyAsync(new(number, code, Name: "Sam"), Ct);
        var user = registration.Value!.User!;
        user.EmailVerified.ShouldBeFalse();
        user.PhoneNumberVerified.ShouldBeTrue();
        user.Name.ShouldBe("Sam");
        (await sessions.GetSessionAsync(Ct)).Value!.User.PhoneNumber.ShouldBe(number);
        (await phone.VerifyAsync(new(number, code), Ct)).StatusCode.ShouldBe(400);
        var reset = await SendPhone(phone, number, true);
        (await phone.VerifyAsync(new(number, reset), Ct)).StatusCode.ShouldBe(400);
        (await phone.ResetPasswordAsync(new(number, reset, "short"), Ct)).StatusCode.ShouldBe(400);
        (await phone.ResetPasswordAsync(new(number, reset, password), Ct)).StatusCode.ShouldBe(200);
        (await sessions.GetSessionAsync(Ct)).Value.ShouldBeNull();
        (await phone.ResetPasswordAsync(new(number, reset, password), Ct)).StatusCode.ShouldBe(400);
        (await phone.SignInAsync(new(number, new string('x', 129)), Ct)).StatusCode.ShouldBe(400);
        (await phone.SignInAsync(new(number, "wrong"), Ct)).StatusCode.ShouldBe(401);
        (await phone.SignInAsync(new(number, password), Ct)).Value!.User!.Id.ShouldBe(user.Id);
        (await phone.RemoveAsync(new(password), Ct)).StatusCode.ShouldBe(403);
        var email = scope.ServiceProvider.GetRequiredService<ICredentialManagement>();
        const string address = "phone-upgrade@example.test";
        (await email.ChangeEmailAsync(new(password, address), Ct)).StatusCode.ShouldBe(200);
        var change = fixture.Inbox.Messages.Last(m => m.Recipient == address);
        (await email.ConfirmEmailChangeAsync(new(change.Token), Ct)).StatusCode.ShouldBe(200);
        var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
        (await auth.SignInAsync(new(address, password), Ct)).Value!.User!.PhoneNumber.ShouldBe(number);
        (await phone.RemoveAsync(new(password), Ct)).StatusCode.ShouldBe(200);
        (await phone.SignInAsync(new(number, password), Ct)).StatusCode.ShouldBe(401);
        var another = await phone.VerifyAsync(new(number, await SendPhone(phone, number)), Ct);
        another.Value!.User!.Id.ShouldNotBe(user.Id);
    }

    [Fact]
    public async Task PhoneProofsAreSingleUseAndTenantBoundEvenDuringConcurrentRedemption()
    {
        const string number = "+12025550102";
        using var one = Scope();
        using var two = Scope("two");
        var code = await SendPhone(Phone(one), number);
        (await Phone(two).ConsumeOtpAsync(number, code, Ct)).StatusCode.ShouldBe(400);
        using var client = Client();
        var body = new { phoneNumber = number, code };
        (await client.PostAsJsonAsync("phone-number/consume-otp", body, Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        var race = await Task.WhenAll(Enumerable.Range(0, 4)
            .Select(_ => client.PostAsJsonAsync("phone-number/verify", body, Ct)));
        race.Count(r => r.IsSuccessStatusCode).ShouldBe(1);
        var other = await Phone(two).VerifyAsync(new(number, await SendPhone(Phone(two), number), DisableSession: true), Ct);
        other.StatusCode.ShouldBe(200);
        (await two.ServiceProvider.GetRequiredService<ISessionService>().GetSessionAsync(Ct)).Value.ShouldBeNull();
        var again = await Phone(two).VerifyAsync(new(number, await SendPhone(Phone(two), number)), Ct);
        again.Value!.User!.Id.ShouldBe(other.Value!.User!.Id);
    }

    [Fact]
    public async Task PhoneAttemptsExpiryReplacementAndDeliveryErrorsFailClosed()
    {
        using var scope = Scope();
        var phone = Phone(scope);
        const string number = "+12025550103";
        (await phone.SendOtpAsync(new("202 555 0103"), Ct)).StatusCode.ShouldBe(400);
        var old = await SendPhone(phone, number);
        var current = await SendPhone(phone, number);
        if (old != current) (await phone.ConsumeOtpAsync(number, old, Ct)).IsSuccess.ShouldBeFalse();
        (await phone.ConsumeOtpAsync(number, current, Ct)).IsSuccess.ShouldBeTrue();
        (await phone.ConsumeOtpAsync(number, current, Ct)).IsSuccess.ShouldBeFalse();
        var code = await SendPhone(phone, number);
        var guesses = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => phone.ConsumeOtpAsync(number, "wrong", Ct)));
        guesses.All(r => !r.IsSuccess).ShouldBeTrue();
        (await phone.ConsumeOtpAsync(number, code, Ct)).StatusCode.ShouldBe(400);
        const string expiring = "+12025550110";
        code = await SendPhone(phone, expiring);
        fixture.Advance(TimeSpan.FromMinutes(5));
        try { (await phone.ConsumeOtpAsync(expiring, code, Ct)).StatusCode.ShouldBe(400); }
        finally { fixture.Advance(TimeSpan.FromMinutes(-5)); }
        failSms = true;
        try { (await phone.SendOtpAsync(new(expiring), Ct)).StatusCode.ShouldBe(503); }
        finally { failSms = false; }
        (await phone.ConsumeOtpAsync(expiring, sms.Last().Code, Ct)).StatusCode.ShouldBe(400);
    }

    [Fact]
    public async Task PhoneLinkRequiresOwnerAndRejectsStaleRecoveryAfterReplacement()
    {
        using var scope = Scope();
        var phone = Phone(scope);
        const string first = "+12025550104", second = "+12025550105", password = "link-phone-password";
        var proof = new PhoneVerification(first, await SendPhone(phone, first), true, CurrentPassword: password);
        (await phone.VerifyAsync(proof, Ct)).StatusCode.ShouldBe(401);
        var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
        var signup = await auth.SignUpAsync(new("link-phone@example.test", password, "Alex"), Ct);
        (await phone.VerifyAsync(proof with { CurrentPassword = "wrong" }, Ct)).StatusCode.ShouldBe(401);
        (await phone.VerifyAsync(proof, Ct)).Value!.User!.Id.ShouldBe(signup.Value!.User!.Id);
        var reset = await SendPhone(phone, first, true);
        (await phone.SignInAsync(new(first, password), Ct)).StatusCode.ShouldBe(200);
        (await phone.VerifyAsync(new(second, await SendPhone(phone, second), true, CurrentPassword: password), Ct))
            .StatusCode.ShouldBe(200);
        (await phone.ResetPasswordAsync(new(first, reset, "changed-password"), Ct)).StatusCode.ShouldBe(400);
        (await phone.SignInAsync(new(second, password), Ct)).StatusCode.ShouldBe(200);
        reset = await SendPhone(phone, second, true);
        await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => phone.ResetPasswordAsync(new(second, "wrong", password), Ct)));
        (await phone.ResetPasswordAsync(new(second, reset, password), Ct)).StatusCode.ShouldBe(400);
    }

    [Theory]
    [InlineData("closed", 403)]
    [InlineData("verified", 403)]
    [InlineData("restricted", 404)]
    [InlineData("screening", 400)]
    [InlineData("mandatory", 200)]
    public async Task PhoneRegistrationHonorsTenantPolicy(string tenant, int status)
    {
        using var scope = Scope(tenant);
        var phone = Phone(scope);
        const string number = "+12025550106";
        var result = await phone.VerifyAsync(new(number, await SendPhone(phone, number)), Ct);
        result.StatusCode.ShouldBe(status);
        if (status == 200) result.Value!.TwoFactorRequired.ShouldBeTrue();
        (await scope.ServiceProvider.GetRequiredService<ISessionService>().GetSessionAsync(Ct)).Value.ShouldBeNull();
    }
    [Fact]
    public async Task OtherRoutesCannotAssignOrOverwritePhoneCredentials()
    {
        using var client = Client();
        const string phoneNumber = "+12025550107", email = "other-route@example.test";
        var data = new { phoneNumber, email, name = "Other", password = "other-route-password" };
        (await client.PostAsJsonAsync("sign-up/email", data, Ct)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await client.PostAsJsonAsync("sign-in/email-otp", new { email, phoneNumber, code = "wrong" }, Ct))
            .StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await client.PostAsJsonAsync("update-user", new { phoneNumber }, Ct)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await client.PostAsJsonAsync("sign-up/email", new { email, data.name, data.password, phoneNumber = "" }, Ct))
            .EnsureSuccessStatusCode();
        (await client.PostAsJsonAsync("sign-up/email", data, Ct)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        using var disabled = Scope("short");
        (await Phone(disabled).SendOtpAsync(new(phoneNumber), Ct)).StatusCode.ShouldBe(403);
    }

    private sealed class PhoneGate : IUserProvisioningHooks
    {
        public ValueTask<string?> BeforeCreateAsync(ProvisioningRequest request, CancellationToken cancellation) =>
            ValueTask.FromResult(request.Source == ProvisioningSource.PhoneNumber ? null : request.Name);
    }

    [Fact]
    public async Task PhoneRegistrationCanBeVetoedBeforeCreation()
    {
        using var host = factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.AddScoped<IUserProvisioningHooks, PhoneGate>()));
        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        const string number = "+12025550108";
        var phone = Phone(scope);
        var result = await phone.VerifyAsync(new(number, await SendPhone(phone, number)), Ct);
        result.StatusCode.ShouldBe(403);
        (await phone.RequestPasswordResetAsync(new(number), Ct)).StatusCode.ShouldBe(200);
        sms.Any(m => m.PhoneNumber == number && m.PasswordReset).ShouldBeFalse();
    }

    [Fact]
    public async Task ProviderVerificationIsBoundToCurrentIssueAndRunsOnlyAfterPasswordValidation()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        var verified = 0;
        var resets = 0;
        using var host = factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.Configure<PhoneNumberOptions>(o =>
            {
                o.VerifyOtp = async (message, code, ct) =>
                {
                    Interlocked.Increment(ref calls);
                    if (code == "slow")
                    {
                        entered.TrySetResult();
                        await resume.Task.WaitAsync(ct);
                        return true;
                    }
                    return code == (message.PasswordReset ? "provider-reset" : "provider-login");
                };
                o.OnVerified = (_, _, _, _) => { verified++; return Task.CompletedTask; };
                o.OnPasswordReset = (_, _, _, _) => { resets++; return Task.CompletedTask; };
            })));
        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        const string number = "+12025550109";
        var phone = Phone(scope);
        await SendPhone(phone, number);
        var slow = phone.ConsumeOtpAsync(number, "slow", Ct);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await SendPhone(phone, number);
        resume.SetResult();
        (await slow).StatusCode.ShouldBe(400);
        (await phone.ConsumeOtpAsync(number, "provider-login", Ct)).StatusCode.ShouldBe(200);
        await SendPhone(phone, number);
        (await phone.VerifyAsync(new(number, "wrong"), Ct)).StatusCode.ShouldBe(400);
        (await phone.VerifyAsync(new(number, "provider-login"), Ct)).StatusCode.ShouldBe(200);
        verified.ShouldBe(1);
        await SendPhone(phone, number, true);
        var before = calls;
        (await phone.ResetPasswordAsync(new(number, "provider-reset", "short"), Ct)).StatusCode.ShouldBe(400);
        calls.ShouldBe(before);
        (await phone.ResetPasswordAsync(new(number, "provider-login", "new-phone-password"), Ct)).StatusCode.ShouldBe(400);
        (await phone.ResetPasswordAsync(new(number, "provider-reset", "new-phone-password"), Ct)).StatusCode.ShouldBe(200);
        resets.ShouldBe(1);
    }

    [Fact]
    public async Task DeliveryCooldownAndEncryptedProofRemainScopedToRecipient()
    {
        using var host = factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.Configure<PhoneNumberOptions>(o => o.ForTenant = (_, _) => new(Digits: 8))));
        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var phone = Phone(scope);
        const string number = "+12025550111";
        await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => phone.SendOtpAsync(new(number), Ct)));
        var code = sms.Single().Code;
        code.Length.ShouldBe(8);
        (await phone.SendOtpAsync(new(number), Ct)).StatusCode.ShouldBe(429);
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Ct)).ShouldBeTrue();
        var row = await db.Set<EmailProof>().SingleAsync(p => p.Email == number, Ct);
        (row.ProtectedCode == code).ShouldBeFalse();
        (await phone.ConsumeOtpAsync("+12025550112", code, Ct)).StatusCode.ShouldBe(400);
        row.Failures = -1;
        await db.SaveChangesAsync(Ct);
        (await phone.ConsumeOtpAsync(number, code, Ct)).StatusCode.ShouldBe(400);
    }

    private sealed class RejectPasswordCommit : DbTransactionInterceptor
    {
        public override ValueTask<InterceptionResult> TransactionCommittingAsync(DbTransaction transaction,
            TransactionEventData data, InterceptionResult result, CancellationToken cancellationToken = default)
        {
            if (data.Context?.ChangeTracker.Entries<User>().Any() == true)
                throw new InvalidOperationException("Simulated rollback");
            return ValueTask.FromResult(result);
        }
    }

    [Fact]
    public async Task FailedPhoneResetCommitPreservesPasswordAndSession()
    {
        const string number = "+12025550113", password = "existing-password";
        using var scope = Scope();
        var phone = Phone(scope);
        var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
        var owner = (await auth.SignUpAsync(new("rollback-phone@example.test", password, "Owner"), Ct)).Value!.User!;
        (await phone.VerifyAsync(new(number, await SendPhone(phone, number), true, CurrentPassword: password), Ct))
            .StatusCode.ShouldBe(200);
        (await phone.SignInAsync(new(number, password), Ct)).StatusCode.ShouldBe(200);
        using var host = factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.ConfigureDbContext<AuthDb>(o => o.AddInterceptors(new RejectPasswordCommit()))));
        using var failing = host.Services.CreateScope();
        failing.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var code = await SendPhone(phone, number, true);
        await Should.ThrowAsync<InvalidOperationException>(() =>
            Phone(failing).ResetPasswordAsync(new(number, code, "different-password"), Ct));
        (await scope.ServiceProvider.GetRequiredService<ISessionService>().GetSessionAsync(Ct)).Value!.User.Id.ShouldBe(owner.Id);
        (await phone.SignInAsync(new(number, password), Ct)).StatusCode.ShouldBe(200);
    }

    [Fact]
    public async Task ConcurrentProviderResetGuessesReserveOnlyTheAllowedAttempts()
    {
        var comparisons = 0;
        using var host = factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.Configure<PhoneNumberOptions>(o => o.VerifyOtp = (message, code, _) =>
            {
                if (message.PasswordReset) Interlocked.Increment(ref comparisons);
                return Task.FromResult(code == "accepted");
            })));
        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        const string number = "+12025550114";
        var phone = Phone(scope);
        await SendPhone(phone, number);
        (await phone.VerifyAsync(new(number, "accepted"), Ct)).StatusCode.ShouldBe(200);
        await SendPhone(phone, number, true);
        var attempts = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ =>
            phone.ResetPasswordAsync(new(number, "refused", "new-phone-password"), Ct)));
        attempts.All(r => r.StatusCode == 400).ShouldBeTrue();
        (await phone.ResetPasswordAsync(new(number, "accepted", "new-phone-password"), Ct)).StatusCode.ShouldBe(400);
        comparisons.ShouldBe(3);
        await SendPhone(phone, number, true);
        var winners = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ =>
            phone.ResetPasswordAsync(new(number, "accepted", "new-phone-password"), Ct)));
        winners.Count(r => r.IsSuccess).ShouldBe(1);
        (await phone.SignInAsync(new(number, "new-phone-password"), Ct)).StatusCode.ShouldBe(200);
    }

    [Fact]
    public async Task LinkingAnOwnedNumberCannotTransferItOrFireTheVerificationCallback()
    {
        const string number = "+12025550115", free = "+12025550116", password = "linking-password";
        using var original = Scope();
        var owner = Phone(original);
        var id = (await owner.VerifyAsync(new(number, await SendPhone(owner, number)), Ct)).Value!.User!.Id;
        var events = new List<(Guid UserId, string Number)>();
        using var host = factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.Configure<PhoneNumberOptions>(o =>
            {
                o.VerifyOtp = (_, code, _) => Task.FromResult(code == "provider-approved");
                o.OnVerified = (_, userId, destination, _) =>
                {
                    events.Add((userId, destination));
                    return Task.CompletedTask;
                };
            })));
        using var other = host.Services.CreateScope();
        other.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var second = (await other.ServiceProvider.GetRequiredService<IAuthService>()
            .SignUpAsync(new("second-phone@example.test", password, "Other"), Ct)).Value!.User!.Id;
        var phone = Phone(other);
        await SendPhone(phone, number);
        (await phone.VerifyAsync(new(number, "provider-approved", true, CurrentPassword: password), Ct))
            .StatusCode.ShouldBe(409);
        events.ShouldBeEmpty();
        await SendPhone(phone, free);
        (await phone.VerifyAsync(new(free, "provider-approved", true, CurrentPassword: password), Ct))
            .StatusCode.ShouldBe(200);
        events.Single().ShouldBe((second, free));
        (await owner.VerifyAsync(new(number, await SendPhone(owner, number)), Ct)).Value!.User!.Id.ShouldBe(id);
    }

    [Fact]
    public async Task DisablingPhoneLoginInvalidatesPhoneSessionsAndBlocksPendingCodes()
    {
        var enabled = true;
        using var host = factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.Configure<PhoneNumberOptions>(o => o.ForTenant = (_, _) =>
                enabled ? new(SignUpOnVerification: true, ResendSeconds: 0) : null)));
        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var phone = Phone(scope);
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
        const string number = "+12025550117";
        (await phone.VerifyAsync(new(number, await SendPhone(phone, number)), Ct)).StatusCode.ShouldBe(200);
        (await sessions.GetSessionAsync(Ct)).Value.ShouldNotBeNull();
        var code = await SendPhone(phone, number);
        enabled = false;
        (await sessions.GetSessionAsync(Ct)).Value.ShouldBeNull();
        (await phone.VerifyAsync(new(number, code), Ct)).StatusCode.ShouldBe(403);
        (await phone.RequestPasswordResetAsync(new(number), Ct)).StatusCode.ShouldBe(403);
        (await phone.SignInAsync(new(number, "unused"), Ct)).StatusCode.ShouldBe(403);
    }

    private sealed class PhoneProfile : IUserProvisioningHooks
    {
        public ProvisioningRequest? Request { get; private set; }
        public ValueTask<string?> BeforeCreateAsync(ProvisioningRequest request, CancellationToken cancellation)
        {
            Request = request;
            return ValueTask.FromResult<string?>(request.Name + " " + request.Attributes!["lastName"]);
        }
    }

    [Fact]
    public async Task RegistrationForwardsOnlyConfiguredProfileFieldsToProvisioning()
    {
        var profile = new PhoneProfile();
        using var host = factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
        {
            s.AddSingleton<IUserProvisioningHooks>(profile);
            s.Configure<PhoneNumberOptions>(o => o.ForTenant = (_, _) =>
                new(SignUpOnVerification: true) { RegistrationFields = ["lastName"] });
        }));
        using var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://one.example.test/api/auth/"), HandleCookies = false
        });
        const string phoneNumber = "+12025550118";
        (await client.PostAsJsonAsync("phone-number/send-otp", new { phoneNumber }, Ct)).EnsureSuccessStatusCode();
        var code = sms.Single().Code;
        var invalid = new { phoneNumber, code, additionalFields = new { role = "admin" } };
        (await client.PostAsJsonAsync("phone-number/verify", invalid, Ct)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        profile.Request.ShouldBeNull();
        var valid = new { phoneNumber, code, name = "Sam", additionalFields = new { lastName = "Lee" } };
        var result = await client.PostAsJsonAsync("phone-number/verify", valid, Ct);
        result.EnsureSuccessStatusCode();
        (await result.Content.ReadFromJsonAsync<SignInOutcome>(Ct))!.User!.Name.ShouldBe("Sam Lee");
        profile.Request!.Source.ShouldBe(ProvisioningSource.PhoneNumber);
        profile.Request.Subject.ShouldBe(phoneNumber);
        profile.Request.Attributes!.Count.ShouldBe(1);
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("\"phoneNumber\"")]
    public async Task ProfileUpdateRejectsMissingOrNonObjectBodies(string body)
    {
        using var client = Client();
        using var content = new StringContent(body, System.Text.Encoding.UTF8, "application/json");
        (await client.PostAsync("update-user", content, Ct)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    private sealed class RejectPhoneIssue : DbTransactionInterceptor
    {
        public override ValueTask<InterceptionResult> TransactionCommittingAsync(DbTransaction transaction,
            TransactionEventData data, InterceptionResult result, CancellationToken cancellationToken = default)
        {
            if (data.Context?.ChangeTracker.Entries<EmailProof>().Any() == true)
                throw new InvalidOperationException("Rejected proof issue");
            return ValueTask.FromResult(result);
        }
    }

    [Fact]
    public async Task FailedProofWritesCannotTriggerDeliveryOrExposeRecoveryEligibility()
    {
        const string number = "+12025550119", unknown = "+12025550120";
        using var scope = Scope();
        var phone = Phone(scope);
        (await phone.VerifyAsync(new(number, await SendPhone(phone, number)), Ct)).StatusCode.ShouldBe(200);
        var pending = await SendPhone(phone, number);
        using var host = factory.WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.ConfigureDbContext<AuthDb>(o => o.AddInterceptors(new RejectPhoneIssue()))));
        using var failing = host.Services.CreateScope();
        failing.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var unavailable = Phone(failing);
        (await unavailable.SendOtpAsync(new(unknown), Ct)).StatusCode.ShouldBe(503);
        (await unavailable.SendOtpAsync(new(number), Ct)).StatusCode.ShouldBe(503);
        var missing = await unavailable.RequestPasswordResetAsync(new(unknown), Ct);
        var existing = await unavailable.RequestPasswordResetAsync(new(number), Ct);
        missing.StatusCode.ShouldBe(200);
        existing.ShouldBe(missing);
        sms.Count.ShouldBe(2);
        (await phone.ConsumeOtpAsync(number, pending, Ct)).StatusCode.ShouldBe(200);
    }

    [Fact]
    public async Task RecoveryAndVerificationKeepIndependentRowsAndCountEachWrongCodeOnce()
    {
        const string number = "+12025550121";
        using var scope = Scope();
        var phone = Phone(scope);
        (await phone.VerifyAsync(new(number, await SendPhone(phone, number)), Ct)).StatusCode.ShouldBe(200);
        var verify = await SendPhone(phone, number);
        await SendPhone(phone, number, true);
        var reset = await SendPhone(phone, number, true);
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Ct)).ShouldBeTrue();
        var rows = db.Set<EmailProof>().AsNoTracking().Where(x => x.Email == number);
        (await rows.CountAsync(Ct)).ShouldBe(2);
        for (var i = 1; i <= 2; i++)
        {
            (await phone.ConsumeOtpAsync(number, "wrong", Ct)).StatusCode.ShouldBe(400);
            (await rows.SingleAsync(x => x.Kind == "phone-verify", Ct)).Failures.ShouldBe(i);
            (await rows.SingleAsync(x => x.Kind == "phone-reset", Ct)).Failures.ShouldBe(0);
        }
        (await phone.ConsumeOtpAsync(number, verify, Ct)).StatusCode.ShouldBe(200);
        (await phone.ResetPasswordAsync(new(number, reset, "independent-password"), Ct)).StatusCode.ShouldBe(200);
        (await rows.AnyAsync(Ct)).ShouldBeFalse();
    }
}
