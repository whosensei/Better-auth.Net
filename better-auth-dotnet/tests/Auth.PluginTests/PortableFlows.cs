using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using Auth.Core.Credentials;
using Auth.Social;
using Auth.TwoFactor;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Auth.PluginTests;

public partial class PortablePluginTests
{
    private sealed class FlowStore : ISocialFlowStore, ISocialRegistration
    {
        public SocialFlowState? Saved { get; private set; }
        public Task AddAsync(SocialFlowState flow, CancellationToken cancellation)
        {
            Saved = flow;
            return Task.CompletedTask;
        }

        public Task<SocialFlowState?> ConsumeAsync(string hash, bool confirmation, CancellationToken cancellation) =>
            throw new InvalidOperationException();
        public Task RemoveAsync(string hash, CancellationToken cancellation) => throw new InvalidOperationException();
        public Task<bool> HasInvitationAsync(string hash, CancellationToken cancellation) => Task.FromResult(false);
        public Task<AuthFailure?> CheckAsync(string email, string? invitationHash, CancellationToken cancellation) =>
            throw new InvalidOperationException();
        public Task<AuthResult<PluginUser>> RegisterAsync(string email, string name, CancellationToken cancellation) => throw new InvalidOperationException();
    }

    [Fact]
    public async Task SocialStartBindsPkceAndStateToTheSuppliedStoreAndClient()
    {
        var tenant = new Tenant();
        var services = Services(tenant);
        var store = new FlowStore();
        services.AddSingleton<ISocialFlowStore>(store);
        services.AddSingleton<ISocialRegistration>(store);
        services.AddSocialLogin(options => options.ForTenant = (_, _) => new SocialPolicy
        {
            Callback = new Uri("https://example.test/callback"), Google = new("client", "secret")
        });
        await using var provider = services.BuildServiceProvider(validateScopes: true);
        await using var scope = provider.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ISocialLoginService>();
        var result = await service.StartAsync(new("google"), TestContext.Current.CancellationToken);
        var query = System.Web.HttpUtility.ParseQueryString(new Uri(result.Value!.Url).Query);
        var verifier = provider.GetRequiredService<AnonymousClient>().State.Read("__Host-auth.social").ShouldNotBeNull();
        var saved = store.Saved.ShouldNotBeNull();
        saved.TenantId.ShouldBe(tenant.Id);
        saved.StateHash.ShouldBe(OpaqueToken.Hash(query["state"] + verifier));
        query["code_challenge"].ShouldBe(Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))));
        query["nonce"].ShouldBe(saved.Nonce);
    }

    // Starting a challenge for an enrolled user should leave the encrypted seed untouched.
    private sealed class ChallengeStore(FactorState state) : IFactorStore, IPluginProtection
    {
        public int Saves { get; private set; }
        public Task<FactorState?> FindAsync(Guid userId, CancellationToken cancellation) =>
            Task.FromResult(userId == state.UserId ? state : null);
        public Task<bool> SaveAsync(FactorState value, CancellationToken cancellation, bool? enrollment = null)
        {
            value.ShouldBeSameAs(state);
            enrollment.ShouldBeNull();
            Saves++;
            return Task.FromResult(true);
        }

        public Task<FactorState?> LockChallengeAsync(string hash, CancellationToken cancellation) =>
            throw new InvalidOperationException();
        public Task CancelDeliveryAsync(FactorState value, CancellationToken cancellation) => throw new InvalidOperationException();
        public Task ForgetDevicesAsync(Guid userId, CancellationToken cancellation) => throw new InvalidOperationException();
        public string Seal(string value, params string[] purposes) => throw new InvalidOperationException();
        public string? Open(string value, params string[] purposes) => throw new InvalidOperationException();
    }

    [Fact]
    public async Task MfaIssuesAChallengeThroughAnIndependentStore()
    {
        var tenant = new Tenant();
        var services = Services(tenant);
        var user = new PluginUser(tenant.Id, new(Guid.NewGuid(), "lee@example.test", "Lee", true, true,
            false, null, null), true, Guid.NewGuid(), Guid.NewGuid(), null);
        var state = new FactorState(user) { ProtectedSecret = "opaque" };
        var store = new ChallengeStore(state);
        services.AddSingleton<IFactorStore>(store);
        services.AddSingleton<IPluginProtection>(store);
        services.AddLogging();
        services.AddTwoFactor();
        await using var provider = services.BuildServiceProvider(validateScopes: true);
        await using var scope = provider.CreateAsyncScope();
        var gate = scope.ServiceProvider.GetRequiredService<ITwoFactorGate>();
        var result = await gate.ChallengeAsync(user, new ClientState(), null);
        result!.Value!.TwoFactorRequired.ShouldBeTrue();
        store.Saves.ShouldBe(1);
        state.ChallengeHash.ShouldBe(OpaqueToken.Hash(result.Value.Challenge!));
        state.CredentialVersion.ShouldBe(user.CredentialVersion);
        state.ProtectedSecret.ShouldBe("opaque");
    }
}
