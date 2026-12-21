using System.Text.Json;
using Auth.Social;
using Shouldly;

namespace Auth.UnitTests;

public sealed class GenericOAuthTests
{
    private static readonly SocialPolicy Policy = new() { Callback = new("https://one.example.test/callback") };
    private static readonly ProviderCredentials Client = new("fixture-client", new string('s', 32));

    [Fact]
    public async Task PresetsUseDistinctProviderIdsAndNormalizeProviderProfiles()
    {
        var issuer = new Uri("https://identity.example.test/");
        var directory = Guid.NewGuid();
        GenericOAuthProvider[] presets =
        [
            OAuthPresets.Auth0(issuer, Client), OAuthPresets.Keycloak(issuer, Client),
            OAuthPresets.Okta(issuer, Client), OAuthPresets.MicrosoftEntraId(directory, Client),
            OAuthPresets.Slack(Client), OAuthPresets.Line(Client), OAuthPresets.Gumroad(Client),
            OAuthPresets.HubSpot(Client, (_, _) => throw new NotSupportedException()),
            OAuthPresets.Patreon(Client), OAuthPresets.Yandex(Client)
        ];
        var providers = presets.Select(p => Provider.Create(Policy, p)).ToArray();
        providers.Select(p => p.ConfigurationHash).Distinct().Count().ShouldBe(10);
        providers[0].Issuer.ShouldBe("https://identity.example.test/");
        providers[1].Issuer.ShouldBe("https://identity.example.test");
        providers[2].Issuer.ShouldBe("https://identity.example.test");
        providers[3].Issuer.ShouldBe($"https://login.microsoftonline.com/{directory:D}/v2.0");
        providers[4].Keys.ShouldBe("https://slack.com/openid/connect/keys");
        providers[5].Generic!.IdTokenAlgorithm.ShouldBe("HS256");
        const string email = "fixture@example.test";
        foreach (var provider in providers)
        {
            object payload = provider.Name switch
            {
                "gumroad" => new { user = new { user_id = 123, email, name = "Sam" } },
                "hubspot" => new { signed_access_token = new { userId = 123 }, user = email },
                "patreon" => new { data = new { id = "123", attributes = new { full_name = "Sam", email, is_email_verified = true } } },
                "yandex" => new { id = 123, real_name = "Sam", default_email = email },
                _ => new { sub = "123", name = "Sam", email, email_verified = true }
            };
            var profile = await OAuthProtocol.MapAsync(provider, JsonSerializer.SerializeToElement(payload),
                TestContext.Current.CancellationToken);
            profile.Subject.ShouldBe("123");
            profile.Email.ShouldBe(email);
            OAuthProtocol.Identity(provider, profile)!.Verified.ShouldBeFalse();
            OAuthProtocol.Identity(provider, profile with { Subject = " " }).ShouldBeNull();
        }
    }

    [Fact]
    public void RejectsReservedProvidersAndUnsafeOverrides()
    {
        var config = OAuthPresets.Slack(Client);
        foreach (var invalid in new[]
        {
            config with { Id = "google" }, config with { Id = "microsoft" }, config with { Id = "../a" },
            config with { Id = new string('a', 65) }, config with { Authorization = new("http://insecure.test/") },
            config with { Callback = new("https://client.test/callback?next=bad") },
            config with { AuthorizationParameters = new Dictionary<string, string> { ["redirect_uri"] = "https://elsewhere.test" } },
            config with { TokenHeaders = new Dictionary<string, string> { ["Host"] = "elsewhere.test" } },
            config with { Scopes = ["email"] }, config with { IdTokenAlgorithm = "none" },
            config with { IdTokenAlgorithm = "HS256", AllowDirectIdToken = true }
        })
            Should.Throw<InvalidOperationException>(() => Provider.Create(Policy, invalid));
    }
}
