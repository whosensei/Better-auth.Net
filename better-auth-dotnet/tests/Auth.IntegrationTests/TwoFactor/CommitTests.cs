using System.Data.Common;
using System.Net;
using Auth.SqlServer;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class TwoFactorTests
{
    private sealed class RejectProofCommit : DbTransactionInterceptor
    {
        public bool? PublishedBeforeCommit { get; private set; }

        public override ValueTask<InterceptionResult> TransactionCommittingAsync(DbTransaction transaction,
            TransactionEventData eventData, InterceptionResult result, CancellationToken cancellationToken = default)
        {
            if (eventData.Context?.ChangeTracker.Entries<TwoFactorState>().Any() == true)
            {
                var response = new HttpContextAccessor().HttpContext!.Response;
                PublishedBeforeCommit = response.Headers.ContainsKey("Set-Cookie");
                throw new InvalidOperationException("Rejected proof commit");
            }
            return ValueTask.FromResult(result);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FailedCommitPublishesNothingAndRestoresProof(bool recovery)
    {
        using var client = fixture.Client("one");
        var (secret, codes, _) = await Enroll(client);
        fixture.Advance(TimeSpan.FromSeconds(60));
        var challenge = await Body(await Login(client));
        var code = recovery ? codes[0].GetString()! : CurrentCode(secret);
        var reject = new RejectProofCommit();
        await using var host = fixture.Factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.ConfigureDbContext<AuthDb>(options => options.AddInterceptors(reject))));
        using var failing = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = client.BaseAddress!, HandleCookies = false
        });
        var error = await Verify(failing, challenge, code, !recovery);
        error.StatusCode.ShouldBe(HttpStatusCode.InternalServerError);
        error.Headers.Contains("Set-Cookie").ShouldBeFalse();
        reject.PublishedBeforeCommit.ShouldBe(false);

        var retry = await Verify(client, challenge, code, !recovery);
        retry.EnsureSuccessStatusCode();
        Cookie(retry).ShouldNotBeNullOrEmpty();
        if (!recovery) Cookie(retry, "__Host-auth.trusted_device").ShouldNotBeNullOrEmpty();
        (await Verify(client, challenge, code)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
