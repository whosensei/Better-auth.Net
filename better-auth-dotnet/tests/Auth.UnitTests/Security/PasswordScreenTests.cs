using Auth.Security;
using Shouldly;

namespace Auth.UnitTests;

public class PasswordScreenTests
{
    private const string Suffix = "123456789012345678901234567890ABCDE";

    [Fact]
    public void RangeLookupChecksTheExactSuffixAndIgnoresPadding()
    {
        PwnedPasswords.Parse(Suffix + ":0\r\n" + new string('A', 35) + ":432", Suffix).ShouldBeFalse();
        PwnedPasswords.Parse(Suffix.ToLowerInvariant() + ":1\r\n", Suffix).ShouldBeTrue();
    }

    [Theory]
    [InlineData("")]
    [InlineData("not a range")]
    [InlineData(Suffix + ":-1")]
    [InlineData(Suffix + ":1x")]
    [InlineData(Suffix + ":01")]
    [InlineData(Suffix + ":1\ncorrupt")]
    public void MalformedResponsesAreNeverTreatedAsSafe(string input) =>
        Should.Throw<InvalidDataException>(() => PwnedPasswords.Parse(input, Suffix));

    [Fact]
    public void LocalScreenAndPolicyHaveSafeDefaults()
    {
        var policy = new SecurityPolicy();
        policy.CheckPwnedPasswords.ShouldBeFalse();
        PasswordScreen.BlockedLocally("Password123!", policy).ShouldBeTrue();
        PasswordScreen.BlockedLocally("a long unique test phrase", policy).ShouldBeFalse();
        Should.Throw<InvalidOperationException>(() => (policy with { FailureLimit = 0 }).Validate());
        Should.Throw<InvalidOperationException>(() => (policy with { LockDuration = TimeSpan.Zero }).Validate());
        Should.Throw<InvalidOperationException>(() => (policy with { RequestWindow = TimeSpan.FromDays(31) }).Validate());
    }
}
