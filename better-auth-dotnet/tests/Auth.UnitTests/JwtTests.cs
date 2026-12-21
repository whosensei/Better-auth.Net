using System.Security.Cryptography;
using Auth.Core.Sessions;
using Auth.Jwt;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.UnitTests;

public class JwtTests
{
    private readonly byte[] key = RandomNumberGenerator.GetBytes(32);

    private IAccessTokenCodec Codec(string issuer = "studio", string audience = "api", byte[]? secret = null)
    {
        using var services = new ServiceCollection().AddAuthJwt(issuer, audience, secret ?? key).BuildServiceProvider();
        return services.GetRequiredService<IAccessTokenCodec>();
    }

    [Fact]
    public async Task RequiresCorrectSignatureTenantIssuerAudienceAndTime()
    {
        var now = DateTimeOffset.UnixEpoch.AddDays(100);
        var subject = new AccessTokenSubject(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var codec = Codec();
        var jwt = codec.Issue(subject, now, now.AddMinutes(10));
        (await codec.ValidateAsync(jwt, subject.TenantId, now)).ShouldBe(subject);
        (await codec.ValidateAsync(jwt, Guid.NewGuid(), now)).ShouldBeNull();
        (await codec.ValidateAsync(jwt, subject.TenantId, now.AddSeconds(-1))).ShouldBeNull();
        (await codec.ValidateAsync(jwt, subject.TenantId, now.AddMinutes(10))).ShouldBeNull();
        (await Codec("other").ValidateAsync(jwt, subject.TenantId, now)).ShouldBeNull();
        (await Codec(audience: "other").ValidateAsync(jwt, subject.TenantId, now)).ShouldBeNull();
        (await Codec(secret: RandomNumberGenerator.GetBytes(32)).ValidateAsync(jwt, subject.TenantId, now)).ShouldBeNull();
        (await codec.ValidateAsync("invalid", subject.TenantId, now)).ShouldBeNull();
    }

    [Fact]
    public void RejectsShortSigningKeys() => Should.Throw<ArgumentException>(() => Codec(secret: new byte[16]));

    [Fact]
    public void RejectsUnsafeSigningAndDiscoveryConfiguration()
    {
        var options = new JwtOptions { Issuer = "studio", Audiences = ["api"] };
        foreach (var invalid in new[]
        {
            options with { Algorithms = ["none"] }, options with { Algorithms = ["HS256"] },
            options with { Algorithms = ["ES256", "ES256"] }, options with { Audiences = [] },
            options with { GracePeriod = TimeSpan.Zero }, options with { RotationInterval = TimeSpan.Zero },
            options with { Lifetime = TimeSpan.Zero }, options with { JwksPath = "/token" },
            options with { JwksPath = "/../public" }, options with { JwksPath = "/{key}" },
            options with { RemoteKeys = (_, _) => throw new InvalidOperationException() }
        })
            Should.Throw<ArgumentException>(() => new ServiceCollection().AddAuthJwt(invalid));
    }
}
