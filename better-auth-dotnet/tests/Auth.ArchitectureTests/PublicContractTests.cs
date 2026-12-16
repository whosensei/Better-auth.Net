using Auth.Abstractions;
using Shouldly;

namespace Auth.ArchitectureTests;

public class PublicContractTests
{
    [Fact]
    public void ServiceContractsAreIndependentOfTheWebHostAndDatabase()
    {
        var assembly = typeof(IAuthService).Assembly;
        assembly.GetReferencedAssemblies().ShouldNotContain(a =>
            a.Name!.StartsWith("Microsoft.") || a.Name.StartsWith("Auth."));
        var services = assembly.ExportedTypes.Where(t => t.IsInterface &&
            t.Namespace != typeof(Auth.Abstractions.Plugins.IPluginRunner).Namespace && t != typeof(IAuthContext));
        foreach (var method in services.SelectMany(t => t.GetMethods()))
        {
            method.GetParameters().Last().ParameterType.ShouldBe(typeof(CancellationToken));
            method.ReturnType.GetGenericTypeDefinition().ShouldBe(typeof(Task<>));
            method.ReturnType.GenericTypeArguments.Single().GetGenericTypeDefinition().ShouldBe(typeof(AuthResult<>));
        }
    }
}
