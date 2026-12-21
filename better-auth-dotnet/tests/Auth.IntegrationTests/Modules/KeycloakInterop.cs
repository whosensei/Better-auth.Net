using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json;
using System.Xml;
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.Enterprise;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed partial class ModuleTests
{
    private sealed class LiveHooks(HostDirectory directory) : IUserProvisioningHooks
    {
        public ValueTask<IdentityResolution> ResolveAsync(ProvisioningRequest input, CancellationToken ct)
        {
            directory.Resolutions.Add(input);
            return ValueTask.FromResult(directory.Owners.TryGetValue(input.Email, out var id)
                ? IdentityResolution.Existing(id) : IdentityResolution.Default);
        }

        public ValueTask<string?> BeforeCreateAsync(ProvisioningRequest input, CancellationToken ct) =>
            ValueTask.FromResult<string?>(input.Source == ProvisioningSource.Admin ? input.Name : $"Employee via {input.Source}");
    }

    [Theory]
    [InlineData("one", true)]
    [InlineData("keycloak", false)]
    public async Task KeycloakInterop(string slug, bool jit)
    {
        var issuer = Environment.GetEnvironmentVariable("AUTH_TEST_ISSUER");
        Assert.SkipWhen(issuer == null, "Run tests/keycloak.sh for the disposable live provider.");
        var secret = Environment.GetEnvironmentVariable("AUTH_TEST_SECRET")!;
        using var pinned = X509Certificate2.CreateFromPem(File.ReadAllText(Environment.GetEnvironmentVariable("AUTH_TEST_CERT")!));
        HttpClientHandler Transport(bool cookies) => new()
        {
            AllowAutoRedirect = false, UseCookies = cookies,
            ServerCertificateCustomValidationCallback = (request, certificate, _, errors) =>
                request.RequestUri!.Host == "localhost" && certificate != null && certificate.RawData.SequenceEqual(pinned.RawData) &&
                (errors & ~System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors) == 0
        };
        using var transport = new HttpClient(Transport(false));
        var metadata = System.Xml.Linq.XElement.Parse(await transport.GetStringAsync(issuer + "/protocol/saml/descriptor", Ct));
        var pem = metadata.Descendants().First(e => e.Name.LocalName == "KeyDescriptor" &&
            (string?)e.Attribute("use") == "signing").Descendants().First(e => e.Name.LocalName == "X509Certificate").Value;
        var endpoint = issuer + "/protocol/openid-connect/";
        var directory = new HostDirectory();
        using var live = fixture.Factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
        {
            services.AddSingleton(directory);
            services.AddScoped<IUserProvisioningHooks, LiveHooks>();
            services.AddSingleton<TimeProvider>(TimeProvider.System);
            services.Configure<EnterpriseOptions>(options => options.ForTenant = (_, tenant) => tenant != slug ? [] :
            [
                new("live", "example.test", issuer!, "auth-test", new(endpoint + "auth"),
                    new($"https://{slug}.example.test/api/auth/sso/callback/live"),
                    new(new(endpoint + "token"), new(endpoint + "certs"), secret), Directory: null, AllowRegistration: jit, AllowFirstLoginBinding: !jit,
                    OidcOptions: jit ? null : new(["openid", "profile", "email"], "client_secret_basic", new(endpoint + "userinfo")),
                    Mapping: jit ? null : new(Extra: new Dictionary<string,string> { ["login"] = "preferred_username" })),
                new("live-saml", "example.test", issuer!, "https://sp.example.test", new(issuer + "/protocol/saml"),
                    new($"https://{slug}.example.test/api/auth/sso/saml2/sp/acs/live-saml"),
                    SigningCertificatePem: PemEncoding.WriteString("CERTIFICATE", Convert.FromBase64String(pem)),
                    Directory: null, AllowRegistration: jit, AllowFirstLoginBinding: !jit,
                    NameIdFormat: jit ? null : "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
            ]);
            services.AddHttpClient(EnterpriseExtensions.HttpClientName)
                .ConfigurePrimaryHttpMessageHandler(() => Transport(false));
        }));
        HttpClient Client(string tenant) => live.CreateClient(new()
        {
            BaseAddress = new Uri($"https://{tenant}.example.test/api/auth/"),
            AllowAutoRedirect = false, HandleCookies = true
        });
        using var admin = Client("admin");
        const string tenants = "/api/platform/tenants";
        if (!jit)
        {
            (await admin.PostAsJsonAsync("/api/platform/sign-in/email",
                new { email = "owner@example.test", password = "platform-test-password" }, Ct)).EnsureSuccessStatusCode();
            (await admin.PostAsJsonAsync(tenants, new { slug, registrationMode = "admin-only" }, Ct)).EnsureSuccessStatusCode();
            (await admin.PostAsJsonAsync($"{tenants}/{slug}/settings", new
            {
                registrationMode = "admin-only", allowPassword = false, googleEnabled = false, microsoftEnabled = false
            }, Ct)).EnsureSuccessStatusCode();
        }

        foreach (var saml in new[] { false, true })
        {
            var username = saml ? "saml" : "live";
            var email = username + "@example.test";
            if (jit)
            {
                var createdUser = (await SignInAsync(saml, username, true))!;
                createdUser.Email.ShouldBe(email);
                createdUser.Name.ShouldBe(saml ? "Employee via Saml" : "Employee via Oidc");
                directory.Resolutions.Last().Issuer.ShouldBe(issuer);
                continue;
            }

            using var scope = live.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
            (await db.BindAsync(slug, Ct)).ShouldBeTrue();
            db.Current!.AllowRegistration.ShouldBeFalse();
            await SignInAsync(saml, username, false);
            (await db.Users.AnyAsync(u => u.Email == email, Ct)).ShouldBeFalse();

            var created = await admin.PostAsJsonAsync($"{tenants}/{slug}/users", new { email, name = "Existing user" }, Ct);
            created.EnsureSuccessStatusCode();
            var owner = (await created.Content.ReadFromJsonAsync<UserResponse>(Ct))!.Id;
            directory.Owners.Add(email, owner);
            var bindings = db.Set<FederationIdentity>().AsNoTracking().Where(i => i.UserId == owner);
            (await bindings.AnyAsync(Ct)).ShouldBeFalse();
            (await db.Set<DirectoryUser>().AnyAsync(d => d.UserId == owner, Ct)).ShouldBeFalse();
            var first = (await SignInAsync(saml, username, true))!;
            first.Id.ShouldBe(owner);
            first.EmailVerified.ShouldBeTrue();
            first.Name.ShouldBe("Existing user");
            var binding = await bindings.SingleAsync(Ct);
            (await SignInAsync(saml, username, true))!.Id.ShouldBe(owner);
            directory.Resolutions.Last().BoundUserId.ShouldBe(owner);
            if (!saml) directory.Resolutions.Last().Attributes!["login"].ShouldBe(username);
            (await bindings.SingleAsync(Ct)).SubjectHash.ShouldBe(binding.SubjectHash);
            (await db.Users.CountAsync(u => u.Email == email, Ct)).ShouldBe(1);
        }

        async Task<UserResponse?> SignInAsync(bool saml, string username, bool allowed)
        {
            using var app = Client(slug);
            var id = saml ? "live-saml" : "live";
            var start = await app.PostAsJsonAsync("sign-in/sso", new EnterpriseRequest(id), Ct);
            start.EnsureSuccessStatusCode();
            var begin = (await start.Content.ReadFromJsonAsync<Uri>(Ct))!;
            using var browser = new HttpClient(Transport(true));
            var html = await browser.GetStringAsync(begin, Ct);
            static string Extract(string page, string pattern)
            {
                var match = System.Text.RegularExpressions.Regex.Match(page, pattern);
                if (!match.Success) throw new InvalidOperationException("Missing expected Keycloak form field.");
                return WebUtility.HtmlDecode(match.Groups[1].Value);
            }
            var action = new Uri(Extract(html, "action=\"([^\"]+)\""));
            action.GetLeftPart(UriPartial.Authority).ShouldBe(begin.GetLeftPart(UriPartial.Authority));
            using var data = new FormUrlEncodedContent(new Dictionary<string,string>
            {
                ["username"] = username, ["password"] = Environment.GetEnvironmentVariable("AUTH_TEST_PASSWORD")!
            });
            using var reply = await browser.PostAsync(action, data, Ct);
            Func<Task<HttpResponseMessage>> callback;
            if (saml)
            {
                var form = await reply.Content.ReadAsStringAsync(Ct);
                string Field(string name) => Extract(form, "name=\"" + name + "\"[^>]*value=\"([^\"]+)\"");
                var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
                document.LoadXml(Encoding.UTF8.GetString(Convert.FromBase64String(Field("SAMLResponse"))));
                var signed = new SignedXml(document);
                var signatures = document.GetElementsByTagName("Signature", SignedXml.XmlDsigNamespaceUrl);
                signed.LoadXml((XmlElement)signatures[signatures.Count - 1]!);
                using var signingCertificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(pem));
                signed.CheckSignature(signingCertificate, true).ShouldBeTrue("Keycloak assertion signature against metadata");
                var acs = Extract(form, "action=\"([^\"]+)\"");
                acs.ShouldBe($"{app.BaseAddress}sso/saml2/sp/acs/{id}");
                using var crossSite = Client(slug);
                var bridge = await crossSite.PostAsync(acs, new FormUrlEncodedContent(new Dictionary<string,string>
                {
                    ["RelayState"] = Field("RelayState"), ["SAMLResponse"] = Field("SAMLResponse")
                }), Ct);
                bridge.EnsureSuccessStatusCode();
                form = await bridge.Content.ReadAsStringAsync(Ct);
                var verify = Extract(form, "action=\"([^\"]+)\"");
                callback = () => app.PostAsync(verify, new FormUrlEncodedContent(new Dictionary<string,string>
                {
                    ["RelayState"] = Field("RelayState"), ["SAMLResponse"] = Field("SAMLResponse")
                }), Ct);
            }
            else
            {
                var redirect = reply.Headers.Location!;
                redirect.GetLeftPart(UriPartial.Path).ShouldBe($"{app.BaseAddress}sso/callback/{id}");
                callback = () => app.GetAsync(redirect, Ct);
            }
            using var login = await callback();
            login.StatusCode.ShouldBe(allowed ? HttpStatusCode.OK : HttpStatusCode.Forbidden, id);
            if (!allowed)
            {
                (await app.GetStringAsync("get-session", Ct)).ShouldBe("null");
                return null;
            }
            var session = await app.GetFromJsonAsync<JsonElement>("get-session", Ct);
            var user = (await login.Content.ReadFromJsonAsync<SignInOutcome>(Ct))!.User!;
            session.GetProperty("user").GetProperty("id").GetGuid().ShouldBe(user.Id);
            (await callback()).IsSuccessStatusCode.ShouldBeFalse();
            return user;
        }
    }
}
