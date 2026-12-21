using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json;
using System.Xml;
using Auth.Abstractions;
using Auth.Enterprise;
using Auth.Core.Credentials;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    internal const string Secret = "directory-test-bearer-material-only-";
    private static readonly RSA SigningKey = RSA.Create(2048);
    internal static readonly X509Certificate2 Certificate = new CertificateRequest("CN=Test", SigningKey,
        HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

    internal static EnterpriseProvider[] Providers(string slug)
    {
        var oidc = new EnterpriseProvider("oidc", "example.test", "https://accounts.google.com", "google-test",
            new("https://id.test/authorize"), new($"https://{slug}.example.test/api/auth/sso/callback/oidc"),
            new(new("https://id.test/token"), new("https://id.test/keys"), "fixture-secret"), AllowRegistration: true);
        return [oidc, oidc with { Id = "existing", AllowRegistration = false, AllowFirstLoginBinding = slug is "one" or "closed",
            Callback = new($"https://{slug}.example.test/api/auth/sso/callback/existing") },
            oidc with { Id = "branch", Directory = "branch", Callback = new($"https://{slug}.example.test/api/auth/sso/callback/branch") },
            oidc with { Id = "managed", AllowFirstLoginBinding = true, Directory = "staff", Callback = new($"https://{slug}.example.test/api/auth/sso/callback/managed") },
            new("saml", "example.test", "https://id.test", "https://sp.test", new("https://id.test/login"),
                new($"https://{slug}.example.test/api/auth/sso/saml2/sp/acs/saml"),
                SigningCertificatePem: Certificate.ExportCertificatePem(), AllowRegistration: true,
                Logout: new("https://id.test/logout"), AllowIdpInitiated: true, AllowFirstLoginBinding: slug == "closed")];
    }

    private IServiceScope Scope(string slug = "one")
    {
        var scope = fixture.Factory.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant(slug, IPAddress.Loopback);
        return scope;
    }

    [Fact]
    public async Task EmailProofsAreBoundedAndCannotBeReused()
    {
        const string email = "proof@example.test";
        using var client = fixture.Client("one");
        var send = new { email };
        const string request = "email-otp/send-verification-otp";
        const string verify = "sign-in/email-otp";
        (await client.PostAsJsonAsync(request, send, Ct)).EnsureSuccessStatusCode();
        var code = fixture.Inbox.Latest("one", email, CredentialPurpose.SignInOtp);
        (await client.PostAsJsonAsync(request, send, Ct)).EnsureSuccessStatusCode();
        fixture.Inbox.Latest("one", email, CredentialPurpose.SignInOtp).ShouldBe(code);
        for (var i = 0; i < 3; i++)
            (await client.PostAsJsonAsync(verify, new { email, code = "incorrect" }, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.PostAsJsonAsync(verify, new { email, code }, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.PostAsJsonAsync(request, send, Ct)).EnsureSuccessStatusCode();
        code = fixture.Inbox.Latest("one", email, CredentialPurpose.SignInOtp);
        using var other = fixture.Client("two");
        (await other.PostAsJsonAsync(verify, new { email, code }, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var attempts = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ => client.PostAsJsonAsync(verify, new { email, code }, Ct)));
        attempts.Count(r => r.IsSuccessStatusCode).ShouldBe(1);
        (await client.PostAsJsonAsync("sign-in/magic-link", send, Ct)).EnsureSuccessStatusCode();
        var message = fixture.Inbox.Messages.Last(m => m.Recipient == email);
        message.Link!.Fragment.ShouldContain(message.Token);
        var proof = new { email, code = message.Token };
        (await client.PostAsJsonAsync("magic-link/verify", proof, Ct)).EnsureSuccessStatusCode();
        (await client.PostAsJsonAsync("magic-link/verify", proof, Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task OtpConfirmationRespectsCredentialPurpose()
    {
        const string email = "confirm@example.test";
        using var scope = Scope();
        var service = scope.ServiceProvider.GetRequiredService<IPasswordlessService>();
        (await service.SendAsync(new("invalid"), Ct)).StatusCode.ShouldBe(400);
        (await service.SendAsync(new(email), Ct)).IsSuccess.ShouldBeTrue();
        (await service.SignInAsync(new(email, fixture.Inbox.Latest("one", email, CredentialPurpose.SignInOtp)), false, Ct)).StatusCode.ShouldBe(200);
        foreach (var kind in new[] { "email-verification", "forget-password", "change-email" })
        {
            var target = kind == "change-email" ? "changed-proof@example.test" : email;
            const string password = "test-otp-change-password";
            (await service.SendAsync(new(target, kind, password), Ct)).IsSuccess.ShouldBeTrue();
            var code = fixture.Inbox.Messages.Last(m => m.Recipient == target).Token;
            var proof = new EmailRedemption(target, code, NewPassword: password);
            (await service.SignInAsync(proof, false, Ct)).IsSuccess.ShouldBeFalse();
            (await service.ConfirmAsync(kind, proof, Ct)).IsSuccess.ShouldBeTrue();
            if (kind == "forget-password")
            {
                fixture.Advance(TimeSpan.FromMinutes(2));
                (await service.SendAsync(new(email), Ct)).StatusCode.ShouldBe(200);
                (await service.SignInAsync(new(email, fixture.Inbox.Latest("one", email, CredentialPurpose.SignInOtp)), false, Ct)).StatusCode.ShouldBe(200);
            }
        }
        fixture.Inbox.FailDelivery = true;
        try { (await service.SendAsync(new("fail-proof@example.test"), Ct)).StatusCode.ShouldBe(503); }
        finally { fixture.Inbox.FailDelivery = false; }
    }

    [Fact]
    public async Task RefillRestoresOnlyTheConfiguredBudget()
    {
        using var scope = Scope("two");
        var service = scope.ServiceProvider.GetRequiredService<IPasswordlessService>();
        const string email = "refill@example.test";
        await service.SendAsync(new(email), Ct);
        await service.SignInAsync(new(email, fixture.Inbox.Latest("two", email, CredentialPurpose.SignInOtp)), false, Ct);
        var keys = scope.ServiceProvider.GetRequiredService<IApiKeyService>();
        var key = (await keys.CreateAsync(new("reports", Metadata: "monthly"), Ct)).Value!;
        (await keys.VerifyAsync(key.Key, [], Ct)).StatusCode.ShouldBe(200);
        (await keys.VerifyAsync(key.Key, [], Ct)).StatusCode.ShouldBe(401);
        fixture.Advance(TimeSpan.FromMinutes(1));
        (await keys.VerifyAsync(key.Key, [], Ct)).StatusCode.ShouldBe(200);
        var info = (await keys.GetAsync(key.Info.Id, Ct)).Value!;
        info.Metadata.ShouldBe("monthly");
        info.LastRefillAt.ShouldNotBeNull();
        info.Remaining.ShouldBe(0);
    }

    [Fact]
    public async Task PersonalKeysEnforceGrantsOwnershipLimitsAndRevocation()
    {
        using var scope = Scope();
        var email = scope.ServiceProvider.GetRequiredService<IPasswordlessService>();
        var keys = scope.ServiceProvider.GetRequiredService<IApiKeyService>();
        (await keys.ListAsync(cancellation: Ct)).StatusCode.ShouldBe(401);
        const string address = "keys@example.test";
        await email.SendAsync(new(address), Ct);
        await email.SignInAsync(new(address, fixture.Inbox.Latest("one", address, CredentialPurpose.SignInOtp)), false, Ct);
        (await keys.CreateAsync(new("bad", ["admin"]), Ct)).StatusCode.ShouldBe(403);
        (await keys.CreateAsync(new(" "), Ct)).StatusCode.ShouldBe(400);
        var issued = (await keys.CreateAsync(new("worker", ["read"], 120, 3), Ct)).Value!;
        var id = issued.Info.Id;
        (await keys.ListAsync(cancellation: Ct)).Value!.Single().Id.ShouldBe(id);
        (await keys.GetAsync(id, Ct)).Value!.Name.ShouldBe("worker");
        (await keys.VerifyAsync(issued.Key, ["write"], Ct)).StatusCode.ShouldBe(403);
        using var other = Scope("two");
        (await other.ServiceProvider.GetRequiredService<IApiKeyService>().VerifyAsync(issued.Key, [], Ct)).StatusCode.ShouldBe(401);
        for (var i = 0; i < 2; i++) (await keys.VerifyAsync(issued.Key, ["read"], Ct)).IsSuccess.ShouldBeTrue();
        (await keys.VerifyAsync(issued.Key, [], Ct)).StatusCode.ShouldBe(429);
        fixture.Advance(TimeSpan.FromSeconds(61));
        (await keys.UpdateAsync(new(id, "renamed", false), Ct)).IsSuccess.ShouldBeTrue();
        (await keys.VerifyAsync(issued.Key, [], Ct)).StatusCode.ShouldBe(401);
        (await keys.UpdateAsync(new(id, Enabled: true, Permissions: ["read"]), Ct)).IsSuccess.ShouldBeTrue();
        var results = await Task.WhenAll(Enumerable.Range(0, 2).Select(async _ =>
        {
            using var caller = Scope();
            return await caller.ServiceProvider.GetRequiredService<IApiKeyService>().VerifyAsync(issued.Key, [], Ct);
        }));
        results.Count(x => x.IsSuccess).ShouldBe(1);
        fixture.Advance(TimeSpan.FromSeconds(61));
        (await keys.DeleteExpiredAsync(Ct)).Value.ShouldBe(1);
        var key = (await keys.CreateAsync(new("new"), Ct)).Value!;
        (await keys.DeleteAsync(key.Info.Id, Ct)).IsSuccess.ShouldBeTrue();
        (await keys.GetAsync(key.Info.Id, Ct)).StatusCode.ShouldBe(404);
    }
}
