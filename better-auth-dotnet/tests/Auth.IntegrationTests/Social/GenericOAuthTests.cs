using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Auth.Abstractions;
using Auth.Social;
using Auth.SqlServer;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class SocialTests
{
    private WebApplicationFactory<Program> OAuthHost(Func<GenericOAuthProvider> provider) =>
        fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
        {
            services.AddHttpClient(SocialExtensions.HttpClientName)
                .ConfigurePrimaryHttpMessageHandler(() => new TestProvider(fixture.SigningKeys));
            services.AddGenericOAuth(options => options.ForTenant = (_, slug) => new SocialPolicy
            {
                Callback = new Uri($"https://{slug}.example.test/oauth/callback"),
                RequireMfa = false, GenericOAuth = [provider()]
            });
        }));

    private static HttpClient OAuthClient(WebApplicationFactory<Program> host, string slug = "one") =>
        host.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new($"https://{slug}.example.test/api/auth/") });

    [Fact]
    public async Task GenericDiscoveryBindsSessionProfileLogoutAndTenantPolicy()
    {
        var config = TestProvider.TestOAuth();
        await using var host = OAuthHost(() => config);
        using var client = OAuthClient(host);
        var flow = await Begin(client, config.Id, scenario: "profile");
        using var foreign = OAuthClient(host, "two");
        (await Complete(foreign, flow)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var body = await Body(await Complete(client, flow));
        body.GetProperty("user").GetProperty("email").GetString().ShouldBe(email);
        (await Complete(client, flow)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        var selector = new { providerId = config.Id };
        var info = await Body(await client.PostAsJsonAsync("social/account-info", selector, Cancellation));
        info.GetProperty("email").GetString().ShouldBe(email);
        var logout = await Body(await client.PostAsJsonAsync("social/logout-url", selector, Cancellation));
        logout.GetProperty("url").GetString().ShouldBe("https://id.test/logout?client_id=google-test");
        (await client.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.OK);
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Cancellation)).ShouldBeTrue();
        db.Attach(db.Current!);
        db.Current!.GenericOAuthEnabled = false;
        await db.SaveChangesAsync(Cancellation);
        try
        {
            (await client.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
            (await Body(await client.GetAsync("social/providers", Cancellation))).GetArrayLength().ShouldBe(0);
        }
        finally
        {
            db.Current.GenericOAuthEnabled = null;
            await db.SaveChangesAsync(Cancellation);
        }
    }

    [Fact]
    public async Task GenericDiscoveryAndCallbackRejectUntrustedOriginsChangedPolicyAndIdentityMismatch()
    {
        var config = TestProvider.TestOAuth() with { DiscoveryOrigins = [] };
        await using var host = OAuthHost(() => config);
        using var client = OAuthClient(host);
        var input = new StartSocialLogin(config.Id);
        (await client.PostAsJsonAsync("social/start", input, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.BadGateway);
        config = TestProvider.TestOAuth();
        (await client.PostAsJsonAsync("social/start", input with { Issuer = "https://wrong.test" }, Cancellation))
            .StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        var flow = await Begin(client, config.Id, scenario: "profile");
        config = config with { Revision = "2" };
        (await Complete(client, flow)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        foreach (var scenario in new[] { "wrong-profile", "issuer", "audience", "nonce", "signature" })
            (await Complete(client, await Begin(client, config.Id, scenario: scenario))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        config = config with { DisableSignUp = true };
        (await Complete(client, await Begin(client, config.Id, scenario: "profile"))).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await client.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task PlainOAuthUsesNumericIdentityBasicAuthenticationAndProtectedRefresh()
    {
        var refreshed = false;
        var subject = 123L;
        var config = new GenericOAuthProvider("custom-oauth", new("test-client", "fixture-only"), new("https://provider.test"))
        {
            Authorization = new("https://provider.test/login"), Token = new("https://provider.test/token"),
            OpenIdConnect = false, BasicAuthentication = true, TrustVerifiedEmail = true,
            AccessTokenLifetime = TimeSpan.FromSeconds(30), Scopes = ["read"], FormPost = true,
            TokenHeaders = new Dictionary<string, string> { ["X-Client"] = "portal" },
            TokenParameters = refresh => new Dictionary<string, string>
            {
                ["resource"] = refresh ? "api" : "profile", ["grant_type"] = "wrong", ["client_secret"] = "wrong"
            },
            Exchange = async (request, ct) =>
            {
                request.Headers.Authorization!.Scheme.ShouldBe("Basic");
                request.Headers.GetValues("X-Client").Single().ShouldBe("portal");
                var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(ct));
                form.ContainsKey("client_secret").ShouldBeFalse();
                if (form["grant_type"] == "refresh_token")
                {
                    form["resource"].ToString().ShouldBe("api");
                    refreshed = true;
                }
                else
                {
                    form["grant_type"].ToString().ShouldBe("authorization_code");
                    form.ContainsKey("code_verifier").ShouldBeTrue();
                }
                return JsonSerializer.SerializeToElement(new { access_token = "fixture-only", refresh_token = "fixture-only" });
            },
            GetUserInfo = (_, _) => Task.FromResult(JsonSerializer.SerializeToElement(new
            {
                id = subject, sub = "different", email, name = "Dana", email_verified = true
            }))
        };
        await using var host = OAuthHost(() => config);
        using var client = OAuthClient(host);
        var login = await Body(await Complete(client, await Begin(client, config.Id)));
        login.GetProperty("user").GetProperty("name").GetString().ShouldBe("Dana");
        var selector = new { providerId = config.Id };
        fixture.Advance(TimeSpan.FromMinutes(1));
        var info = await Body(await client.PostAsJsonAsync("social/account-info", selector, Cancellation));
        refreshed.ShouldBeTrue();
        info.GetProperty("email").GetString().ShouldBe(email);
        subject++;
        (await client.PostAsJsonAsync("social/tokens/refresh", selector, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.BadGateway);
        (await client.PostAsJsonAsync("social/account-info", selector, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.BadGateway);
    }

    [Fact]
    public async Task GenericKeycloakInterop()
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
        await using var host = fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(services =>
        {
            services.AddHttpClient(SocialExtensions.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => Transport(false));
            services.Configure<SocialOptions>(options => options.ForTenant = (_, _) => new SocialPolicy
            {
                Callback = new("https://one.example.test/api/auth/sso/callback/live"), RequireMfa = false,
                GenericOAuth = [OAuthPresets.Keycloak(new(issuer!), new("auth-test", secret)) with
                    { TrustVerifiedEmail = true, FetchUserInfo = true }]
            });
        }));
        using var client = OAuthClient(host);
        var start = await Body(await client.PostAsJsonAsync("social/start", new { provider = "keycloak" }, Cancellation));
        using var browser = new HttpClient(Transport(true));
        var html = await browser.GetStringAsync(start.GetProperty("url").GetString(), Cancellation);
        var action = new Uri(WebUtility.HtmlDecode(Regex.Match(html, "action=\"([^\"]+)\"").Groups[1].Value));
        action.GetLeftPart(UriPartial.Authority).ShouldBe(new Uri(issuer!).GetLeftPart(UriPartial.Authority));
        using var data = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["username"] = "live", ["password"] = Environment.GetEnvironmentVariable("AUTH_TEST_PASSWORD")!
        });
        using var reply = await browser.PostAsync(action, data, Cancellation);
        var query = QueryHelpers.ParseQuery(reply.Headers.Location!.Query);
        var callback = new SocialCallback(query["state"], query["code"], Issuer: query["iss"]);
        var result = await Body(await client.PostAsJsonAsync("social/complete", callback, Cancellation));
        result.GetProperty("user").GetProperty("email").GetString().ShouldBe("live@example.test");
        (await client.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.OK);
        (await client.PostAsJsonAsync("social/complete", callback, Cancellation)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task DirectTokenRequiresExplicitOptInFreshNonceAndSignUpConsent()
    {
        var config = TestProvider.TestOAuth() with
        {
            FetchUserInfo = false, DisableImplicitSignUp = true, AllowIdpInitiated = true
        };
        await using var host = OAuthHost(() => config);
        using var client = OAuthClient(host);
        async Task<SocialCallback> Assertion(bool signup, bool wrongNonce = false)
        {
            var request = new StartSocialLogin(config.Id, Issuer: config.Issuer.OriginalString, RequestSignUp: signup);
            var begin = await Body(await client.PostAsJsonAsync("social/start", request, Cancellation));
            var query = QueryHelpers.ParseQuery(new Uri(begin.GetProperty("url").GetString()!).Query);
            var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = config.Issuer.OriginalString, Audience = "google-test",
                Claims = new Dictionary<string, object>
                {
                    ["email"] = email, ["email_verified"] = true, ["sub"] = email, ["name"] = "Alex",
                    ["nonce"] = wrongNonce ? "incorrect" : query["nonce"].ToString()
                },
                SigningCredentials = new SigningCredentials(fixture.SigningKeys.Current, SecurityAlgorithms.RsaSha256)
            });
            return new(query["state"], IdToken: token);
        }
        Task<HttpResponseMessage> Finish(SocialCallback value) => client.PostAsJsonAsync("social/complete", value, Cancellation);
        (await Finish(await Assertion(true))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        config = config with { AllowDirectIdToken = true };
        (await Finish(await Assertion(true, true))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await Finish(await Assertion(false))).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        var accepted = await Assertion(true);
        (await Finish(accepted)).EnsureSuccessStatusCode();
        (await Finish(accepted)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await client.PostAsync("sign-out", null, Cancellation)).EnsureSuccessStatusCode();
        (await Finish(await Assertion(false))).EnsureSuccessStatusCode();
    }

    [Theory]
    [InlineData("HS256")]
    [InlineData("HS384")]
    [InlineData("HS512")]
    public async Task PinnedSymmetricTokensAreBoundToTheClientAndNonce(string algorithm)
    {
        var secret = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
        var wrongKey = true;
        var config = OAuthPresets.Line(new("fixture", secret)) with
        {
            IdTokenAlgorithm = algorithm, TrustVerifiedEmail = true,
            Exchange = async (request, ct) =>
            {
                var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(ct));
                var nonce = form["code"].ToString().Split('|')[0];
                var bytes = System.Text.Encoding.UTF8.GetBytes(wrongKey ? new string('x', 64) : secret);
                var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
                {
                    Issuer = "https://access.line.me", Audience = "fixture",
                    Claims = new Dictionary<string, object>
                    {
                        ["nonce"] = nonce, ["email"] = email, ["email_verified"] = true, ["sub"] = email
                    },
                    SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(bytes), algorithm)
                });
                return JsonSerializer.SerializeToElement(new { id_token = token });
            }
        };
        await using var host = OAuthHost(() => config);
        using var client = OAuthClient(host);
        (await Complete(client, await Begin(client, config.Id))).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        wrongKey = false;
        (await Complete(client, await Begin(client, config.Id))).EnsureSuccessStatusCode();
        (await client.GetAsync("/account", Cancellation)).StatusCode.ShouldBe(HttpStatusCode.OK);
    }
}
