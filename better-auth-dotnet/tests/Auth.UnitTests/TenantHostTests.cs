using Auth.Core;
using Shouldly;

namespace Auth.UnitTests;

public class TenantHostTests
{
    [Theory]
    [InlineData("Acme-1.Example.Test", "acme-1")]
    [InlineData("example.test", null)]
    [InlineData("x.y.example.test", null)]
    [InlineData("www.example.test", null)]
    [InlineData("ADMIN.example.test", null)]
    [InlineData("acme.example.test.invalid", null)]
    [InlineData("-a.example.test", null)]
    [InlineData("a-.example.test", null)]
    [InlineData(".example.test", null)]
    [InlineData("a_b.example.test", null)]
    public void ResolvesOnlyTenantSubdomains(string host, string? expected) =>
        TenantHost.Resolve(host, "example.test").ShouldBe(expected);
}
