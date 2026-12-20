using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.ApiKeys;
using Auth.Enterprise;
using Auth.Passwordless;
using Auth.Scim;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.PluginTests;

public partial class PortablePluginTests
{
    [Fact]
    public async Task ModuleContractsResolveWithoutTheWebHostAndHonorCancellation()
    {
        var services = Services(new Tenant());
        services.AddPasswordless();
        services.AddPhoneNumber(_ => { });
        services.AddApiKeys();
        services.AddScim(_ => { });
        services.AddEnterprise(o => o.ForTenant = (_, _) =>
        [
            new("work", "example.test", "https://issuer.test", "app", new("https://id.test/authorize"),
                new("https://app.test/callback"), new(new("https://id.test/token"), new("https://id.test/jwks"), "secret")),
            new("invalid", "example.test", "issuer", "app", new("http://id.test"), new("https://app.test/"), SigningCertificatePem: "invalid")
        ]);
        await using var provider = services.BuildServiceProvider(validateScopes: true);
        await using var scope = provider.CreateAsyncScope();
        var get = scope.ServiceProvider;
        var enterprise = get.GetRequiredService<IEnterpriseService>();
        var ct = TestContext.Current.CancellationToken;
        (await enterprise.ListAsync("example.test", ct)).Value!.Single().Id.ShouldBe("work");
        (await enterprise.ListAsync("other.test", ct)).Value!.ShouldBeEmpty();
        using var source = new CancellationTokenSource();
        await source.CancelAsync();
        await Should.ThrowAsync<OperationCanceledException>(() => get.GetRequiredService<IPasswordlessService>()
            .SendAsync(new("user@example.test"), source.Token));
        await Should.ThrowAsync<OperationCanceledException>(() => get.GetRequiredService<IApiKeyService>()
            .ListAsync(cancellation: source.Token));
        await Should.ThrowAsync<OperationCanceledException>(() => get.GetRequiredService<IScimService>()
            .ExecuteAsync(new("secret", "Groups", "GET"), source.Token));
        await Should.ThrowAsync<OperationCanceledException>(() => get.GetRequiredService<IPhoneNumberService>()
            .SendOtpAsync(new("+12025550100"), source.Token));
        get.GetServices<ISignInPolicy>().Count().ShouldBe(3);
    }

    [Fact]
    public void CredentialRecordsRedactSensitiveFields()
    {
        const string secret = "never-print";
        object[] inputs = [new ScimRequest(secret, "Users", "GET"), new EnterpriseCallback("id", secret, secret),
            new PhoneVerification("+12025550100", secret, CurrentPassword: secret),
            new PhoneReset("+12025550100", secret, secret), new PhoneRemoval(secret),
            new PhoneSignIn("+12025550100", secret),
            new PhoneMessage(Guid.NewGuid(), "one", "+12025550100", secret, false, DateTimeOffset.UtcNow),
            new EmailRedemption("user@example.test", secret, NewPassword: secret),
            new EmailChallengeRequest("user@example.test", CurrentPassword: secret),
            new OidcEndpoints(new("https://id.test/token"), new("https://id.test/keys"), secret)];
        foreach (var input in inputs) input.ToString()!.ShouldNotContain(secret);
    }
}
