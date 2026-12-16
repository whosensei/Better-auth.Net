using System.Reflection;
using Auth.AspNetCore;
using Auth.TwoFactor;
using Shouldly;

namespace Auth.ArchitectureTests;

public class NativeHandlerTests
{
    [Fact]
    public void OperationHandlersKeepWebTypesOutOfTheirSignatures()
    {
        var assemblies = new[] { typeof(Endpoints).Assembly, typeof(TwoFactorExtensions).Assembly,
            typeof(Auth.Social.SocialExtensions).Assembly, typeof(Auth.Security.SecurityExtensions).Assembly };
        foreach (var assembly in assemblies)
        {
            var types = assembly.GetTypes().Where(t => t.Name != "SessionHandler" &&
                (t.Name.EndsWith("Handler") || t.Name is "OperationRunner" or "OperationContext"
                    or "SessionIssuer" or "SessionReader" or "SecurityGuard" or "RequestLimiter"));
            foreach (var type in types)
            foreach (var method in type.GetMethods(BindingFlags.DeclaredOnly | BindingFlags.Public |
                         BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance))
                method.ToString()!.ShouldNotContain("Microsoft.AspNetCore.Http");
        }
    }
}
