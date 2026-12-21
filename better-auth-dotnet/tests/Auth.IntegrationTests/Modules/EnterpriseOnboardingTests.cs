using System.Data.Common;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.Enterprise;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests
{
    [Fact]
    public async Task DiscoveryRequiresApprovalAndUpdatesInvalidateProof()
    {
        using var scope = Scope();
        var management = scope.ServiceProvider.GetRequiredService<IProviderManagement>();
        var input = new ProviderRegistration("auto", "example.test", "https://accounts.google.com", "google-test",
            null, new("https://one.example.test/api/auth/sso/callback/auto"), ClientSecret: "fixture-secret",
            DiscoverOidc: true);
        (await management.GetAsync(input.Id, Ct)).StatusCode.ShouldBe(401);
        fixture.Manager = await Authenticate(scope, "discovery-admin@example.test");
        (await management.RegisterAsync(input with { Issuer = "https://unknown.test" }, Ct)).StatusCode.ShouldBe(403);
        (await management.RegisterAsync(input with { OidcOptions = new(ClockSkew: TimeSpan.FromMinutes(11)) }, Ct))
            .StatusCode.ShouldBe(400);
        var proof = (await management.RegisterAsync(input, Ct)).Value!;
        (await management.RegisterAsync(input with { Id = "extra" }, Ct)).StatusCode.ShouldBe(409);
        var detail = (await management.GetAsync(input.Id, Ct)).Value!;
        detail.Settings.ClientSecret.ShouldBeNull();
        detail.Settings.Keys!.AbsoluteUri.ShouldBe("https://id.test/keys");
        var update = await management.UpdateAsync(input.Id, new(AllowRegistration: true), Ct);
        fixture.TxtRecords = [proof.Value];
        (await management.VerifyAsync(input.Id, Ct)).StatusCode.ShouldBe(403);
        fixture.TxtRecords = [update.Value!.Value];
        (await management.VerifyAsync(input.Id, Ct)).StatusCode.ShouldBe(200);
        (await Login("discovered@example.test", provider: input.Id)).StatusCode.ShouldBe(200);
        (await management.DeleteAsync(input.Id, Ct)).StatusCode.ShouldBe(200);
    }

    [Fact]
    public async Task DomainSelectionHonorsRequestExpiryAndRejectsInconsistentHints()
    {
        var provider = Providers("one")[0] with { OidcOptions = new(RequestLifetime: TimeSpan.FromSeconds(15)) };
        using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
            services.Configure<EnterpriseOptions>(o => o.ForTenant = (_, _) => [provider])));
        using var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant("one", IPAddress.Loopback);
        var service = scope.ServiceProvider.GetRequiredService<IEnterpriseService>();
        (await service.BeginAsync(new(Email: "mail@example.test", Domain: "other.test"), Ct)).StatusCode.ShouldBe(400);
        (await service.BeginAsync(new(Domain: "sub.example.test"), Ct)).StatusCode.ShouldBe(404);
        var url = (await service.BeginAsync(new(Domain: "EXAMPLE.TEST"), Ct)).Value!;
        var query = QueryHelpers.ParseQuery(url.Query);
        var code = $"{query["nonce"]}|{query["code_challenge"]}|expired@example.test|ok";
        using var browser = host.CreateClient(new()
        {
            BaseAddress = new("https://one.example.test/api/auth/"), HandleCookies = false
        });
        var start = await browser.PostAsJsonAsync("sign-in/sso", new EnterpriseRequest(Domain: "example.test"), Ct);
        var web = QueryHelpers.ParseQuery((await start.Content.ReadFromJsonAsync<Uri>(Ct))!.Query);
        var webCode = $"{web["nonce"]}|{web["code_challenge"]}|expired@example.test|ok";
        browser.DefaultRequestHeaders.Add("Cookie", start.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
        fixture.Advance(TimeSpan.FromSeconds(15));
        try
        {
            var result = await service.CompleteAsync(new(provider.Id, query["state"].ToString(), code), Ct);
            // Native state expires at the deadline. Even a browser retaining the cookie must fail SQL consumption.
            result.StatusCode.ShouldBe(400);
            var response = await browser.GetAsync($"sso/callback/oidc?state={web["state"]}&code={Uri.EscapeDataString(webCode)}", Ct);
            response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        }
        finally { fixture.Advance(TimeSpan.FromSeconds(-15)); }
    }

    private sealed class RepeatHook : IUserProvisioningHooks
    {
        internal List<bool> Calls { get; } = [];
        public ValueTask<bool> BeforeCommitAsync(ProvisioningRequest request, Guid userId, bool created,
            DbTransaction transaction, CancellationToken cancellation)
        {
            transaction.Connection.ShouldNotBeNull();
            Calls.Add(created);
            return ValueTask.FromResult(Calls.Count != 2);
        }
    }

    [Fact]
    public async Task SharedCallbackUsesBrowserProofAndReconcilesEveryLogin()
    {
        var hook = new RepeatHook();
        var provider = Providers("one")[0] with
        {
            Callback = new("https://one.example.test/api/auth/sso/callback"), AllowIdpInitiated = true,
            Oidc = new(new("https://id.test/token"), new("https://id.test/keys")),
            OidcOptions = new(TokenAuthentication: "private_key_jwt", KeyId: "rotation")
        };
        using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
        {
            services.AddSingleton<IUserProvisioningHooks>(hook);
            services.Configure<EnterpriseOptions>(o =>
            {
                o.ForTenant = (_, slug) => slug == "one" ? [provider] : [];
                o.ProvisionUserOnEveryLogin = true;
            });
        }));
        const string email = "shared@example.test";
        foreach (var expected in new[] { 200, 403, 200 })
        {
            using var client = host.CreateClient(new()
            {
                BaseAddress = new("https://one.example.test/api/auth/"), AllowAutoRedirect = false, HandleCookies = true
            });
            var bounce = await client.GetAsync("sso/callback/oidc?code=unsolicited", Ct);
            bounce.StatusCode.ShouldBe(HttpStatusCode.Redirect);
            var url = bounce.Headers.Location!;
            if (expected == 403)
            {
                var start = await client.PostAsJsonAsync("sign-in/sso", new EnterpriseRequest(Email: email), Ct);
                url = (await start.Content.ReadFromJsonAsync<Uri>(Ct))!;
                QueryHelpers.ParseQuery(url.Query)["login_hint"].ToString().ShouldBe(email);
            }
            var query = QueryHelpers.ParseQuery(url.Query);
            query["redirect_uri"].ToString().ShouldBe(provider.Callback.AbsoluteUri);
            var code = $"{query["nonce"]}|{query["code_challenge"]}|{email}|ok";
            var path = $"sso/callback?state={query["state"]}&code={Uri.EscapeDataString(code)}";
            ((int)(await client.GetAsync(path, Ct)).StatusCode).ShouldBe(expected);
            (await client.GetAsync(path, Ct)).IsSuccessStatusCode.ShouldBeFalse();
            if (expected == 403) (await client.GetStringAsync("get-session", Ct)).ShouldBe("null");
        }
        hook.Calls.ShouldBe([true, false, false]);
    }

    [Fact]
    public async Task MetadataImportsRolloverKeysAndSignsTheEncodedRedirect()
    {
        using var scope = Scope();
        var management = scope.ServiceProvider.GetRequiredService<IProviderManagement>();
        var service = scope.ServiceProvider.GetRequiredService<IEnterpriseService>();
        (await service.BeginAsync(new(Domain: "example.test"), Ct)).StatusCode.ShouldBe(409);
        (await service.InitiateAsync("oidc", Ct)).IsSuccess.ShouldBeFalse();
        fixture.Manager = await Authenticate(scope, "metadata-admin@example.test");
        using var rsa = RSA.Create(2048);
        using var first = new CertificateRequest("CN=Retiring", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var xml = $"""
            <EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://id.test"
                xmlns:d="http://www.w3.org/2000/09/xmldsig#">
              <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAuthnRequestsSigned="true">
                <KeyDescriptor><d:KeyInfo><d:X509Data>
                  <d:X509Certificate>{Convert.ToBase64String(first.RawData)}</d:X509Certificate>
                  <d:X509Certificate>{Convert.ToBase64String(Certificate.RawData)}</d:X509Certificate>
                </d:X509Data></d:KeyInfo></KeyDescriptor>
                <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://id.test/login"/>
              </IDPSSODescriptor>
            </EntityDescriptor>
            """;
        var input = new ProviderRegistration("roll", "example.test", "https://id.test", "https://sp.test", null,
            new("https://one.example.test/api/auth/sso/saml2/sp/acs/roll"), AllowRegistration: true,
            AllowIdpInitiated: true, SamlMetadataXml: xml, SamlOptions: new(ClockSkew: TimeSpan.FromMinutes(1)));
        (await management.RegisterAsync(input with { Issuer = "different" }, Ct)).StatusCode.ShouldBe(400);
        (await management.RegisterAsync(input with { SamlMetadataXml = "<!DOCTYPE x>" + xml }, Ct)).StatusCode.ShouldBe(400);
        fixture.TxtRecords = [(await management.RegisterAsync(input, Ct)).Value!.Value];
        (await management.VerifyAsync(input.Id, Ct)).StatusCode.ShouldBe(200);
        var url = (await service.BeginAsync(new(input.Id), Ct)).Value!;
        var parts = url.Query[1..].Split("&Signature=");
        SigningKey.VerifyData(Encoding.ASCII.GetBytes(parts[0]), Convert.FromBase64String(Uri.UnescapeDataString(parts[1])),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).ShouldBeTrue();
        using var browser = Scope();
        service = browser.ServiceProvider.GetRequiredService<IEnterpriseService>();
        var response = Response(null, input.Callback.AbsoluteUri, "roll@example.test");
        var callback = new EnterpriseCallback(input.Id, "", Convert.ToBase64String(Encoding.UTF8.GetBytes(response)), true);
        (await service.CompleteAsync(callback, Ct)).StatusCode.ShouldBe(200);
        (await service.CompleteAsync(callback, Ct)).StatusCode.ShouldBe(401);
        (await management.DeleteAsync(input.Id, Ct)).StatusCode.ShouldBe(200);
    }
}
