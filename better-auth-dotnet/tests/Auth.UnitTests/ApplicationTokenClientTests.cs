using System.Net;
using Auth.Abstractions;
using Auth.Jwt;
using Shouldly;

namespace Auth.UnitTests;

public class ApplicationTokenClientTests
{
    private sealed class Clock : TimeProvider
    {
        internal DateTimeOffset Now = DateTimeOffset.UnixEpoch;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Issuer(Clock clock) : IApplicationTokenService
    {
        internal int Exchanges, Rotations;
        internal bool Deny;
        private string? current;

        private AuthResult<TokenPair> Issue() => new(200, new("Bearer", Guid.NewGuid().ToString(),
            current = Guid.NewGuid().ToString(), clock.Now.AddMinutes(5), clock.Now.AddHours(1)));

        public Task<AuthResult<TokenPair>> ExchangeAsync(CancellationToken cancellation = default)
        {
            Exchanges++;
            return Task.FromResult(Issue());
        }

        public async Task<AuthResult<TokenPair>> RefreshAsync(RefreshTokenRequest input, CancellationToken cancellation = default)
        {
            await Task.Yield();
            Rotations++;
            return Deny || current != input.RefreshToken ? new(401, null) : Issue();
        }
    }

    [Fact]
    public async Task ConcurrentReadsShareRotationAndRejectExpiredProof()
    {
        var clock = new Clock();
        var tokens = new Issuer(clock);
        var client = new ApplicationTokenClient(clock, TimeSpan.FromMinutes(1));
        Task<HttpResponseMessage> Read() => client.GetAsync(tokens, (_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)), TestContext.Current.CancellationToken);
        (await Read()).IsSuccessStatusCode.ShouldBeTrue();
        clock.Now = clock.Now.AddMinutes(4);
        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Read()));
        results.All(r => r.IsSuccessStatusCode).ShouldBeTrue();
        tokens.Exchanges.ShouldBe(1);
        tokens.Rotations.ShouldBe(1);
        clock.Now = clock.Now.AddHours(1);
        (await Read()).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        tokens.Rotations.ShouldBe(1);
    }

    [Fact]
    public async Task RetryOnceOnlyForUnauthorizedAndStopAfterRejectedRotation()
    {
        var clock = new Clock();
        var tokens = new Issuer(clock);
        var client = new ApplicationTokenClient(clock, TimeSpan.Zero);
        var calls = 0;
        Task<HttpResponseMessage> Read(HttpStatusCode status) => client.GetAsync(tokens, (_, _) =>
        {
            calls++;
            return Task.FromResult(new HttpResponseMessage(status));
        }, TestContext.Current.CancellationToken);
        (await Read(HttpStatusCode.Forbidden)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        calls.ShouldBe(1);
        (await Read(HttpStatusCode.Unauthorized)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        calls.ShouldBe(3);
        tokens.Deny = true;
        clock.Now = clock.Now.AddMinutes(5);
        for (var i = 0; i < 2; i++)
            (await Read(HttpStatusCode.OK)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        calls.ShouldBe(3);
        tokens.Rotations.ShouldBe(2);
        tokens.Exchanges.ShouldBe(1);
    }
}
