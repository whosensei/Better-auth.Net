using Auth.Social;
using Shouldly;

namespace Auth.UnitTests;

public class SocialProviderTests
{
    [Theory]
    [InlineData("http://company.example.com/callback")]
    [InlineData("https://company.example.com/auth?next=other")]
    [InlineData("https://company.example.com/callback#token")]
    [InlineData("https://user@company.example.com/")]
    public void RejectsUnsafeCallbacks(string callback)
    {
        var policy = new SocialPolicy { Callback = new Uri(callback) };
        Should.Throw<InvalidOperationException>(() => Provider.Resolve(policy, "google"));
    }

    [Fact]
    public void MissingDirectoryOrCredentialsDisablesProvider()
    {
        var policy = new SocialPolicy
        {
            Callback = new Uri("https://one.example.test/callback"),
            Google = new("client", ""), Microsoft = new("client", "secret")
        };
        Provider.Resolve(policy, "microsoft").ShouldBeNull();
        Provider.Resolve(policy, "google").ShouldBeNull();
        Provider.Resolve(policy, "unknown").ShouldBeNull();
    }

    [Fact]
    public void DefaultsRequireLocalMfaAndBindTheClient()
    {
        Provider Google(string id) => Provider.Resolve(new SocialPolicy
        {
            Callback = new Uri("https://one.example.test/callback"), Google = new(id, "secret")
        }, "google")!;
        Google("a").Policy.RequireMfa.ShouldBeTrue();
        Google("a").ConfigurationHash.ShouldNotBe(Google("b").ConfigurationHash);
        Google("a").ToString().ShouldNotContain("secret");
    }
}
