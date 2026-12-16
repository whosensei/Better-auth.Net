using Auth.Security;
using Microsoft.Extensions.Configuration;
using Shouldly;

namespace Auth.UnitTests;

public class PasswordExpiryTests
{
    [Fact]
    public void ExpiryIsOptionalAndUsesTheExactDeadline()
    {
        var start = DateTimeOffset.UnixEpoch;
        new SecurityPolicy().IsExpired(start, start.AddYears(10)).ShouldBeFalse();
        var policy = new SecurityPolicy { PasswordLifetime = TimeSpan.FromDays(90) };
        policy.Validate();
        var end = start.AddDays(90);
        policy.IsExpired(start, end.AddTicks(-1)).ShouldBeFalse();
        policy.IsExpired(start, end).ShouldBeTrue();
        Should.Throw<InvalidOperationException>(() => (policy with { PasswordLifetime = TimeSpan.Zero }).Validate());
    }

    [Fact]
    public void HostConfigurationDoesNotSupplyTenantPasswordPolicies()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Defaults:RequestLimit"] = "400",
            ["Tenants:one:FailureLimit"] = "2",
            ["Tenants:one:PasswordLifetime"] = "90.00:00:00",
            ["Platform:FailureLimit"] = "7"
        }).Build();
        var options = new SecurityOptions();
        options.UseConfiguration(config);
        var one = options.ForTenant(Guid.NewGuid(), "one");
        one.RequestLimit.ShouldBe(400);
        one.PasswordLifetime.ShouldBeNull();
        one.FailureLimit.ShouldBe(5);
        options.Platform.FailureLimit.ShouldBe(7);
    }
}
