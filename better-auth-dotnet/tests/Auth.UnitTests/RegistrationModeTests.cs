using Auth.Core;
using Shouldly;

namespace Auth.UnitTests;

public class RegistrationModeTests
{
    [Theory]
    [InlineData(true, false, "public")]
    [InlineData(false, true, "invitation-only")]
    [InlineData(false, false, "admin-only")]
    public void ResolveStoredRegistrationModes(bool open, bool invited, string expected)
    {
        RegistrationMode.Resolve(open, invited).ShouldBe(expected);
        RegistrationMode.IsValid(expected).ShouldBeTrue();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("open")]
    [InlineData("superadmin")]
    public void RejectsUnknownModes(string? mode) => RegistrationMode.IsValid(mode).ShouldBeFalse();
}
