using Auth.Abstractions;
using Auth.Social;
using Microsoft.AspNetCore.DataProtection;
using Shouldly;
using System.Text.Json;

namespace Auth.UnitTests;

public class ProviderTokenTests
{
    [Fact]
    public void GrantsRespectExpiryScopeAndCredentialReplacement()
    {
        var now = DateTimeOffset.UnixEpoch;
        using var response = JsonDocument.Parse("""
            {"access_token":"private","refresh_token":"original","expires_in":60,
             "refresh_token_expires_in":600,"scope":"email  profile email"}
            """);
        var grant = OAuthGrant.Read(response.RootElement, now, "").ShouldNotBeNull();
        grant.Expires.ShouldBe(now.AddSeconds(60));
        grant.RefreshExpires.ShouldBe(now.AddSeconds(600));
        grant.Scopes.ShouldBe(new[] { "email", "profile" });
        grant.ToString().ShouldNotContain("private");
        new ProviderAccessToken("google", "private", null, []).ToString().ShouldNotContain("private");
        var replacement = grant with { Refresh = "rotated" };
        replacement.WithPrevious(grant).Refresh.ShouldBe("rotated");
        (replacement with { Refresh = null }).WithPrevious(grant).Refresh.ShouldBe("original");
    }

    [Fact]
    public void GrantsCannotMoveBetweenTenantsUsersSubjectsOrClientRegistrations()
    {
        var keys = new GrantProtection(new Auth.AspNetCore.PluginProtection(new EphemeralDataProtectionProvider()));
        Provider Google(string id) => Provider.Resolve(new SocialPolicy
        {
            Callback = new Uri("https://one.example.test/callback"), Google = new(id, "secret")
        }, "google")!;
        var tenant = Guid.NewGuid();
        var google = Google("one");
        var value = keys.Seal(google, tenant, "subject", "owner", new("private", null, null, null, []));
        keys.Open(google, tenant, "subject", "owner", value)!.Access.ShouldBe("private");
        keys.Open(google, Guid.NewGuid(), "subject", "owner", value).ShouldBeNull();
        keys.Open(google, tenant, "subject", "other", value).ShouldBeNull();
        keys.Open(google, tenant, "different", "owner", value).ShouldBeNull();
        keys.Open(Google("two"), tenant, "subject", "owner", value).ShouldBeNull();
    }
}
