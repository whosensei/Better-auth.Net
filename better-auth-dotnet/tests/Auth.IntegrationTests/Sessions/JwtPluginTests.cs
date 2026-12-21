using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Auth.Abstractions;
using Auth.Jwt;
using Auth.SqlServer;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Shouldly;

namespace Auth.IntegrationTests;

public sealed class JwtPluginTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly string[] Algorithms =
        ["EdDSA", "Ed25519", "ES256", "ES384", "ES512", "RS256", "PS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

    private WebApplicationFactory<Program> Host(JwtOptions options) =>
        fixture.Factory.WithWebHostBuilder(b => b.ConfigureServices(s => s.AddAuthJwt(options)));

    private static HttpClient Browser(WebApplicationFactory<Program> host, string slug = "one") =>
        host.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new($"https://{slug}.example.test/api/auth/") });

    private static IServiceScope Native(WebApplicationFactory<Program> host, string slug = "one")
    {
        var scope = host.Services.CreateScope();
        scope.ServiceProvider.GetRequiredService<IAuthContext>().UseTenant(slug, IPAddress.Loopback);
        return scope;
    }

    private static async Task Login(HttpClient browser)
    {
        using var response = await browser.PostAsJsonAsync("sign-up/email",
            new SignUpRequest($"{Guid.NewGuid():N}@example.test", "fixture-session-password", "Sam"), Ct);
        response.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task SessionTokenAndHeaderRequireLiveLoginAndPublicKeysContainNoSecrets()
    {
        using var disabled = fixture.Client("one");
        (await disabled.GetAsync("jwks", Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        await using var host = Host(new()
        {
            Issuer = "https://{tenant}.example.test", Audiences = ["reports", "billing"], Algorithms = ["ES256"],
            SetSessionHeader = true, JwksPath = "/.well-known/jwks.json",
            Subject = u => "member-" + u.Id, Payload = u => new Dictionary<string, object?> { ["name"] = u.Name }
        });
        using var browser = Browser(host);
        using var native = Native(host);
        var server = native.ServiceProvider.GetRequiredService<IJwtServerService>();
        (await browser.GetAsync("jwks", Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await browser.GetAsync("token", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await browser.GetAsync("get-session", Ct)).Headers.Contains("set-auth-jwt").ShouldBeFalse();
        (await browser.PostAsJsonAsync("jwt/sign", new { }, Ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        using var discovery = await browser.GetAsync(".well-known/jwks.json", Ct);
        discovery.Headers.CacheControl!.Public.ShouldBeTrue();
        var json = await discovery.Content.ReadFromJsonAsync<JsonElement>(Ct);
        var jwk = json.GetProperty("keys")[0];
        jwk.EnumerateObject().Select(p => p.Name).Order().ShouldBe(new[] { "alg", "crv", "kid", "kty", "use", "x", "y" });
        await Login(browser);
        var current = await browser.GetAsync("get-session", Ct);
        current.Headers.GetValues("Access-Control-Expose-Headers").ShouldContain("set-auth-jwt");
        (await server.VerifyJwtAsync(current.Headers.GetValues("set-auth-jwt").Single(), Ct)).IsSuccess.ShouldBeTrue();
        var issued = await browser.GetAsync("token", Ct);
        issued.Headers.CacheControl!.NoStore.ShouldBeTrue();
        var token = (await issued.Content.ReadFromJsonAsync<JwtResponse>(Ct))!.Token;
        var payload = (await server.VerifyJwtAsync(token, Ct)).Value;
        payload.GetProperty("iss").GetString().ShouldBe("https://one.example.test");
        payload.GetProperty("name").GetString().ShouldBe("Sam");
        payload.GetProperty("sub").GetString()!.StartsWith("member-").ShouldBeTrue();
        payload.GetProperty("aud").GetArrayLength().ShouldBe(2);
        var validation = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidAudience = "reports", ValidIssuer = "https://one.example.test",
            IssuerSigningKey = new JsonWebKey(jwk.GetRawText()), ValidAlgorithms = ["ES256"],
            LifetimeValidator = (_, end, _, _) => end > fixture.Now.UtcDateTime
        });
        validation.IsValid.ShouldBeTrue();
        var pair = await browser.PostAsync("application-tokens/exchange", null, Ct);
        var access = (await pair.Content.ReadFromJsonAsync<TokenPair>(Ct))!.AccessToken;
        (await server.VerifyJwtAsync(access, Ct)).IsSuccess.ShouldBeFalse();
        browser.DefaultRequestHeaders.Authorization = new("Bearer", access);
        (await browser.GetAsync("token", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        browser.DefaultRequestHeaders.Authorization = null;
        (await browser.PostAsync("sign-out", null, Ct)).EnsureSuccessStatusCode();
        (await browser.GetAsync("token", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await server.VerifyJwtAsync(token, Ct)).IsSuccess.ShouldBeTrue();
    }

    [Fact]
    public async Task EveryAlgorithmSupportsPinnedKeysAndRejectsWrongTenantAndModifiedSignatures()
    {
        await using var host = Host(new() { Issuer = "issuer", Audiences = ["api"], Algorithms = Algorithms });
        using var scope = Native(host);
        using var foreign = Native(host, "two");
        var service = scope.ServiceProvider.GetRequiredService<IJwtServerService>();
        var other = foreign.ServiceProvider.GetRequiredService<IJwtServerService>();
        foreach (var algorithm in Algorithms)
        {
            var result = await service.SignJwtAsync(new("member", Algorithm: algorithm), Ct);
            result.StatusCode.ShouldBe(200);
            var token = result.Value!.Token;
            (await service.VerifyJwtAsync(token, Ct)).IsSuccess.ShouldBeTrue(algorithm);
            (await other.VerifyJwtAsync(token, Ct)).IsSuccess.ShouldBeFalse();
            var parts = token.Split('.');
            var header = JsonSerializer.Deserialize<JsonElement>(Base64UrlEncoder.DecodeBytes(parts[0]));
            header.GetProperty("alg").GetString().ShouldBe(algorithm);
            var kid = header.GetProperty("kid").GetString();
            (await service.SignJwtAsync(new("pinned", KeyId: kid), Ct)).IsSuccess.ShouldBeTrue();
            var wrong = algorithm == "RS256" ? "ES256" : "RS256";
            (await service.SignJwtAsync(new("wrong", Algorithm: wrong, KeyId: kid), Ct)).StatusCode.ShouldBe(400);
            parts[2] = (parts[2][0] == 'A' ? "B" : "A") + parts[2][1..];
            (await service.VerifyJwtAsync(string.Join('.', parts), Ct)).IsSuccess.ShouldBeFalse();
        }
        var keys = await scope.ServiceProvider.GetRequiredService<IJwtService>().GetJwksAsync(Ct);
        keys.Value!.Keys.Select(k => k.Alg).Distinct().Count().ShouldBe(Algorithms.Length);
        foreach (var field in new[] { "sub", "exp", "iss", "aud", "sid", "tenant_id", "iat", "jti", "nbf" })
            (await service.SignJwtAsync(new("member", new Dictionary<string, object?> { [field] = "override" }), Ct))
                .StatusCode.ShouldBe(400);
        (await service.SignJwtAsync(new("member", KeyId: "missing"), Ct)).StatusCode.ShouldBe(400);
        (await service.SignJwtAsync(new("member", Algorithm: "HS256"), Ct)).StatusCode.ShouldBe(400);
        (await service.SignJwtAsync(new("member", Audience: "other"), Ct)).StatusCode.ShouldBe(400);
        foreach (var invalid in new[] { "", "a.b.c", "a..", "e30.e30.AA", new string('x', 17000) })
            (await service.VerifyJwtAsync(invalid, Ct)).StatusCode.ShouldBe(401);
    }

    [Fact]
    public async Task ConcurrentReplicasRotateOnceAndHonorExpiryAndGrace()
    {
        var options = new JwtOptions
        {
            Issuer = "issuer", Audiences = ["api"], RotationInterval = TimeSpan.FromMinutes(5),
            Lifetime = TimeSpan.FromMinutes(10), GracePeriod = TimeSpan.FromMinutes(11)
        };
        await using var host = Host(options);
        await using var replica = Host(options);
        using var scope = Native(host, "two");
        using var peer = Native(replica, "two");
        var service = scope.ServiceProvider.GetRequiredService<IJwtServerService>();
        var second = peer.ServiceProvider.GetRequiredService<IJwtServerService>();
        async Task<string> Discover(WebApplicationFactory<Program> source)
        {
            using var browser = Browser(source, "two");
            return (await browser.GetFromJsonAsync<JwtKeySet>("jwks", Ct))!.Keys.First().Kid;
        }
        var ids = await Task.WhenAll(Enumerable.Range(0, 6).Select(i => Discover(i % 2 == 0 ? host : replica)));
        ids.Distinct().Count().ShouldBe(1);
        var token = (await service.SignJwtAsync(new("member"), Ct)).Value!.Token;
        (await second.VerifyJwtAsync(token, Ct)).IsSuccess.ShouldBeTrue();
        fixture.Advance(TimeSpan.FromMinutes(6));
        var next = await Task.WhenAll(Discover(host), Discover(replica));
        next.Distinct().Count().ShouldBe(1);
        next[0].ShouldNotBe(ids[0]);
        (await second.VerifyJwtAsync(token, Ct)).IsSuccess.ShouldBeTrue();
        (await second.SignJwtAsync(new("member", KeyId: ids[0]), Ct)).IsSuccess.ShouldBeFalse();
        var keys = scope.ServiceProvider.GetRequiredService<IJwtService>();
        (await keys.GetJwksAsync(Ct)).Value!.Keys.Count.ShouldBe(2);
        fixture.Advance(TimeSpan.FromMinutes(5));
        (await service.VerifyJwtAsync(token, Ct)).IsSuccess.ShouldBeFalse();
        fixture.Advance(TimeSpan.FromMinutes(6));
        (await keys.GetJwksAsync(Ct)).Value!.Keys.Any(k => k.Kid == ids[0]).ShouldBeFalse();
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("two", Ct)).ShouldBeTrue();
        (await db.Set<JwtSigningKey>().AnyAsync(k => k.Id == ids[0], Ct)).ShouldBeFalse();
    }

    [Fact]
    public async Task RemoteSignerAndVerifierUseOnlyConfiguredIssuerAudienceAndKeys()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var q = key.ExportParameters(false).Q;
        var jwk = new JwtPublicKey("external", "ES256", "EC", "P-256",
            Base64UrlEncoder.Encode(q.X!), Base64UrlEncoder.Encode(q.Y!));
        var live = true;
        JwtOptions Settings(string issuer, string audience) => new()
        {
            Issuer = issuer, Audiences = [audience], Algorithms = ["ES256"],
            RemoteKeys = (_, _) => Task.FromResult<IReadOnlyList<ExternalJwtKey>>(live ? [new(jwk, true)] : []),
            Sign = (_, _, data, _) => Task.FromResult(key.SignData(data.Span, HashAlgorithmName.SHA256))
        };
        await using var host = Host(Settings("issuer", "api"));
        using var scope = Native(host);
        var server = scope.ServiceProvider.GetRequiredService<IJwtServerService>();
        var token = (await server.SignJwtAsync(new("member", KeyId: "external"), Ct)).Value!.Token;
        (await server.VerifyJwtAsync(token, Ct)).IsSuccess.ShouldBeTrue();
        foreach (var settings in new[] { Settings("wrong", "api"), Settings("issuer", "wrong") })
        {
            await using var other = Host(settings);
            using var foreign = Native(other);
            (await foreign.ServiceProvider.GetRequiredService<IJwtServerService>().VerifyJwtAsync(token, Ct))
                .IsSuccess.ShouldBeFalse();
        }
        live = false;
        (await server.VerifyJwtAsync(token, Ct)).IsSuccess.ShouldBeFalse();
        (await server.SignJwtAsync(new("member"), Ct)).IsSuccess.ShouldBeFalse();
    }

    [Fact]
    public async Task SessionExpiryCapsAssertionsAndProtectedClaimsCannotBeOverridden()
    {
        var options = new JwtOptions { Issuer = "issuer", Audiences = ["api"], SetSessionHeader = true };
        await using var host = Host(options);
        using var browser = Browser(host, "short");
        await Login(browser);
        using var scope = Native(host, "short");
        var server = scope.ServiceProvider.GetRequiredService<IJwtServerService>();
        var token = (await browser.GetFromJsonAsync<JwtResponse>("token", Ct))!.Token;
        var payload = (await server.VerifyJwtAsync(token, Ct)).Value;
        payload.GetProperty("exp").GetInt64().ShouldBe(fixture.Now.AddMinutes(10).ToUnixTimeSeconds());
        fixture.Advance(TimeSpan.FromMinutes(11));
        (await server.VerifyJwtAsync(token, Ct)).IsSuccess.ShouldBeFalse();
        (await browser.GetAsync("token", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        (await browser.GetAsync("get-session", Ct)).Headers.Contains("set-auth-jwt").ShouldBeFalse();
        await using var invalid = Host(options with
        {
            Payload = _ => new Dictionary<string, object?> { ["tenant_id"] = Guid.NewGuid() }
        });
        using var caller = Browser(invalid);
        await Login(caller);
        (await caller.GetAsync("token", Ct)).StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        (await caller.GetAsync("get-session", Ct)).Headers.Contains("set-auth-jwt").ShouldBeFalse();
    }

    [Fact]
    public async Task InvalidExternalSignatureAndUnavailablePrivateKeyFailClosed()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var q = key.ExportParameters(false).Q;
        var publicKey = new JwtPublicKey("remote", "ES256", "EC", "P-256",
            Base64UrlEncoder.Encode(q.X!), Base64UrlEncoder.Encode(q.Y!));
        var options = new JwtOptions { Issuer = "test", Audiences = ["api"], Algorithms = ["ES256"] };
        await using var remote = Host(options with
        {
            RemoteKeys = (_, _) => Task.FromResult<IReadOnlyList<ExternalJwtKey>>([new(publicKey, true)]),
            Sign = (_, _, _, _) => Task.FromResult(new byte[64])
        });
        using var native = Native(remote, "limited");
        var keys = native.ServiceProvider.GetRequiredService<IJwtService>();
        (await keys.GetJwksAsync(Ct)).Value!.Keys.Single().ShouldBe(publicKey);
        var external = native.ServiceProvider.GetRequiredService<IJwtServerService>();
        (await external.SignJwtAsync(new("member"), Ct)).StatusCode.ShouldBe(503);
        await using var local = Host(options);
        using var scope = Native(local, "screening");
        var service = scope.ServiceProvider.GetRequiredService<IJwtServerService>();
        (await service.SignJwtAsync(new("member"), Ct)).IsSuccess.ShouldBeTrue();
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("screening", Ct)).ShouldBeTrue();
        await db.Set<JwtSigningKey>().ExecuteUpdateAsync(set => set.SetProperty(k => k.ProtectedPrivateKey, "unavailable"), Ct);
        (await service.SignJwtAsync(new("member"), Ct)).StatusCode.ShouldBe(503);
    }

    [Fact]
    public async Task RevocationDuringExternalSigningBlocksBothTokenAndSessionHeader()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var q = key.ExportParameters(false).Q;
        var publicKey = new JwtPublicKey("remote", "ES256", "EC", "P-256",
            Base64UrlEncoder.Encode(q.X!), Base64UrlEncoder.Encode(q.Y!));
        using var scope = fixture.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDb>();
        (await db.BindAsync("one", Ct)).ShouldBeTrue();
        Guid userId = default;
        await using var host = Host(new()
        {
            Issuer = "issuer", Audiences = ["api"], Algorithms = ["ES256"], SetSessionHeader = true,
            Subject = user => (userId = user.Id).ToString(),
            RemoteKeys = (_, _) => Task.FromResult<IReadOnlyList<ExternalJwtKey>>([new(publicKey, true)]),
            Sign = async (_, _, data, ct) =>
            {
                var removed = await db.Sessions.Where(s => s.UserId == userId).ExecuteDeleteAsync(ct);
                removed.ShouldBe(1);
                return key.SignData(data.Span, HashAlgorithmName.SHA256);
            }
        });
        using var browser = Browser(host);
        await Login(browser);
        (await browser.GetAsync("token", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        await Login(browser);
        var response = await browser.GetAsync("get-session", Ct);
        response.EnsureSuccessStatusCode();
        response.Headers.Contains("set-auth-jwt").ShouldBeFalse();
        (await browser.GetAsync("/account", Ct)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
