using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.Social;
using Auth.TwoFactor;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.PluginTests;

public partial class PortablePluginTests
{
    private sealed class Tenant : IPluginTenant
    {
        public Guid Id { get; } = Guid.NewGuid();
        public string Slug => "portable";
        public bool AllowPassword => true;
        public bool RequireVerifiedEmail => true;
        public FactorOverrides Factors { get; set; } = new(null, null, null, null, null);
        public bool ProviderEnabled(string provider) => provider == "google";
    }

    private sealed class Clock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(59);
    }

    private sealed class NativeRunner(IServiceScopeFactory scopes, AnonymousClient client) : IPluginRunner
    {
        public async Task<AuthResult<T>> RunAsync<THandler, T>(PluginOperation operation,
            Func<THandler, IPluginClient, CancellationToken, Task<AuthResult<T>>> execute,
            CancellationToken cancellation) where THandler : class
        {
            cancellation.ThrowIfCancellationRequested();
            await using var scope = scopes.CreateAsyncScope();
            var handler = scope.ServiceProvider.GetRequiredService<THandler>();
            return await execute(handler, client, cancellation);
        }
    }

    private static ServiceCollection Services(Tenant tenant)
    {
        var services = new ServiceCollection();
        services.AddSingleton<IPluginTenant>(tenant);
        services.AddSingleton<TimeProvider, Clock>();
        services.AddSingleton<AnonymousClient>();
        services.AddScoped<IPluginRunner, NativeRunner>();
        return services;
    }

    [Fact]
    public async Task TotpUsesOnlyTenantAndClockAndObservesPolicyChanges()
    {
        var tenant = new Tenant();
        var services = Services(tenant);
        services.AddTwoFactor();
        await using var provider = services.BuildServiceProvider(validateScopes: true);
        await using var scope = provider.CreateAsyncScope();
        scope.ServiceProvider.GetService<ISocialLoginService>().ShouldBeNull();
        var server = scope.ServiceProvider.GetRequiredService<ITwoFactorServerService>();
        var key = new TotpSecret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        var ct = TestContext.Current.CancellationToken;
        (await server.GenerateTotpAsync(key, ct)).Value!.Code.ShouldBe("287082");
        tenant.Factors = tenant.Factors with { AllowTotp = false };
        (await server.GenerateTotpAsync(key, ct)).StatusCode.ShouldBe(403);
    }

    [Fact]
    public async Task SocialDiscoveryUsesTheBoundTenantWithoutFactorServices()
    {
        var tenant = new Tenant();
        var services = Services(tenant);
        services.AddSocialLogin(o => o.ForTenant = (id, slug) =>
        {
            id.ShouldBe(tenant.Id);
            slug.ShouldBe(tenant.Slug);
            return new SocialPolicy
            {
                Callback = new Uri("https://example.test/callback"),
                Google = new("google-client", "secret"),
                Microsoft = new("microsoft-client", "secret"),
                MicrosoftDirectoryId = Guid.NewGuid()
            };
        });
        await using var provider = services.BuildServiceProvider(validateScopes: true);
        await using var scope = provider.CreateAsyncScope();
        scope.ServiceProvider.GetService<ITwoFactorService>().ShouldBeNull();
        var service = scope.ServiceProvider.GetRequiredService<ISocialLoginService>();
        var result = await service.ListProvidersAsync(TestContext.Current.CancellationToken);
        result.Value.ShouldBe(new[] { "google" });
    }
}
