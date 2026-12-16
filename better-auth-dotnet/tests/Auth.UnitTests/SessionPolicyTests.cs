using Auth.Core.Sessions;
using Shouldly;

namespace Auth.UnitTests;

public class SessionPolicyTests
{
    private static readonly DateTimeOffset Created = DateTimeOffset.UnixEpoch;
    private readonly SessionPolicy policy = new() { Lifetime = TimeSpan.FromDays(3), MaximumLifetime = TimeSpan.FromDays(5) };

    [Fact]
    public void RenewalsRespectBothLimitsAndLegacySessions()
    {
        policy.Validate();
        var initial = Created.AddDays(3);
        policy.Renew(Created, initial, Created.AddDays(1)).ShouldBe(Created.AddDays(4));
        policy.Renew(Created, Created.AddDays(4), initial).ShouldBe(Created.AddDays(5));
        policy.Renew(null, initial, Created.AddDays(1)).ShouldBe(initial);
        policy.Renew(Created, initial, initial).ShouldBeNull();
        policy.Renew(Created, Created.AddDays(6), Created.AddDays(5)).ShouldBeNull();
    }

    [Fact]
    public void InvalidDurationsFailBeforeIssuance()
    {
        Should.Throw<InvalidOperationException>(() => (policy with { Lifetime = TimeSpan.Zero }).Validate());
        Should.Throw<InvalidOperationException>(() => (policy with { MaximumLifetime = TimeSpan.FromDays(1) }).Validate());
        Should.Throw<InvalidOperationException>(() => (policy with { AccessTokenLifetime = TimeSpan.Zero }).Validate());
    }
}
