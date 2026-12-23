using Auth.AspNetCore;
using Auth.Core;
using Auth.Jwt;
using Auth.TwoFactor;
using Auth.Permissions;
using Auth.SqlServer;
using Shouldly;

namespace Auth.ArchitectureTests;

public class DependencyTests
{
    [Theory]
    [InlineData(typeof(TwoFactorExtensions))]
    [InlineData(typeof(Auth.Social.SocialExtensions))]
    [InlineData(typeof(Auth.Enterprise.EnterpriseExtensions))]
    [InlineData(typeof(Auth.Scim.ScimExtensions))]
    [InlineData(typeof(Auth.ApiKeys.ApiKeyExtensions))]
    [InlineData(typeof(Auth.Passwordless.PasswordlessExtensions))]
    public void PluginsUseOnlyPortableAuthContracts(Type plugin)
    {
        var dependencies = plugin.Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToArray();
        dependencies.Where(name => name.StartsWith("Auth.")).Order()
            .ShouldBe(new[] { "Auth.Abstractions", "Auth.Core" });
        dependencies.ShouldNotContain(name => name.StartsWith("Microsoft.AspNetCore") ||
            name.StartsWith("Microsoft.EntityFrameworkCore") || name.StartsWith("Microsoft.Data.SqlClient"));
        foreach (var assembly in new[] { typeof(Endpoints).Assembly, typeof(AuthDb).Assembly })
            assembly.GetCustomAttributes(typeof(System.Runtime.CompilerServices.InternalsVisibleToAttribute), false)
                .Cast<System.Runtime.CompilerServices.InternalsVisibleToAttribute>()
                .ShouldNotContain(friend => friend.AssemblyName == plugin.Assembly.GetName().Name);
    }

    [Fact]
    public void CoreDoesNotDependOnPersistenceOrHttp()
    {
        var references = typeof(TenantHost).Assembly.GetReferencedAssemblies();
        references.Any(reference => reference.Name!.StartsWith("Auth.") ||
            reference.Name.StartsWith("Microsoft.AspNetCore") ||
            reference.Name.StartsWith("Microsoft.EntityFrameworkCore")).ShouldBeFalse();
    }

    [Fact]
    public void PermissionPluginAndHostDoNotReferenceEachOther() => AssertIndependent(typeof(PermissionEvaluator));

    [Fact]
    public void GuestAccessIsOptionalAndIndependentOfStorage() =>
        AssertIndependent(typeof(Auth.GuestAccess.GuestAccessExtensions));

    [Fact]
    public void RedisIsOptionalAndIndependentOfSql() =>
        AssertIndependent(typeof(Auth.Redis.RedisExtensions));

    [Fact]
    public void JwtPluginAndHostDoNotReferenceEachOther() => AssertIndependent(typeof(JwtExtensions));

    [Fact]
    public void OnlyTheConsumingApplicationChoosesTheTwoFactorPlugin()
    {
        var plugin = typeof(TwoFactorExtensions).Assembly.GetName().Name;
        foreach (var type in new[] { typeof(Endpoints), typeof(AuthDb), typeof(TenantHost), typeof(JwtExtensions) })
            type.Assembly.GetReferencedAssemblies().ShouldNotContain(reference => reference.Name == plugin);
    }

    [Fact]
    public void SocialLoginIsOptionalAndIndependentOfMfaImplementation()
    {
        var plugin = typeof(Auth.Social.SocialExtensions).Assembly;
        foreach (var type in new[] { typeof(Endpoints), typeof(AuthDb), typeof(TenantHost), typeof(TwoFactorExtensions) })
            type.Assembly.GetReferencedAssemblies().ShouldNotContain(reference => reference.Name == plugin.GetName().Name);
        plugin.GetReferencedAssemblies().ShouldNotContain(reference => reference.Name == "Auth.TwoFactor");
    }

    [Fact]
    public void SecurityDependsOnlyOnCoreContracts()
    {
        var security = typeof(Auth.Security.SecurityExtensions).Assembly;
        security.GetReferencedAssemblies().Where(a => a.Name!.StartsWith("Auth."))
            .Select(a => a.Name).ShouldBe(new[] { "Auth.Core" });
        foreach (var type in new[] { typeof(Endpoints), typeof(TenantHost), typeof(AuthDb),
                     typeof(TwoFactorExtensions), typeof(Auth.Social.SocialExtensions) })
            type.Assembly.GetReferencedAssemblies().ShouldNotContain(reference => reference.Name == security.GetName().Name);
    }

    private static void AssertIndependent(Type pluginType)
    {
        var plugin = pluginType.Assembly;
        var host = typeof(Endpoints).Assembly;
        plugin.GetReferencedAssemblies().ShouldNotContain(reference =>
            reference.Name == host.GetName().Name || reference.Name == typeof(AuthDb).Assembly.GetName().Name);
        host.GetReferencedAssemblies().ShouldNotContain(reference => reference.Name == plugin.GetName().Name);
    }
}
