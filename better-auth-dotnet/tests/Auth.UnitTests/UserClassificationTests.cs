using Auth.Core.Users;
using Shouldly;

namespace Auth.UnitTests;

public class UserClassificationTests
{
    [Theory]
    [InlineData(false, null, "org_user")]
    [InlineData(true, "supplier", "external_user")]
    [InlineData(true, "invited", "external_user")]
    [InlineData(true, "partner", "external_user")]
    [InlineData(false, "supplier", null)]
    [InlineData(true, "unknown", null)]
    [InlineData(true, null, null)]
    [InlineData(true, "superadmin", null)]
    public void CategoryRequiresConsistentAndRegisteredSubtype(bool external, string? subtype, string? expected)
    {
        var classification = UserClassification.Resolve(external, subtype,
            ["supplier", "invited", "partner", "superadmin"]);
        classification?.Category.ShouldBe(expected);
    }
}
