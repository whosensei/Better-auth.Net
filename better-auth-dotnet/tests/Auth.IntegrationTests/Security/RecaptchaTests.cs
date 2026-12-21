using Microsoft.AspNetCore.Hosting;
using System.Net;
using System.Net.Http.Json;
using Auth.Security;
using Auth.AspNetCore;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.IntegrationTests;

public class RecaptchaTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private sealed class Google : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var form = await request.Content!.ReadAsStringAsync(ct);
            return new(HttpStatusCode.OK) { Content = JsonContent.Create(new { success = form.EndsWith("response=accepted") }) };
        }
    }

    [Fact]
    public async Task EmailOperationsRequireProofBeforeWriting()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = fixture.Factory.WithWebHostBuilder(host => host.ConfigureServices(services =>
        {
            services.AddUsername();
            services.AddGoogleRecaptcha(_ => new() { SecretKey = "fixture" });
            services.AddHttpClient(GoogleRecaptchaExtensions.ClientName)
                .ConfigurePrimaryHttpMessageHandler(() => new Google());
        }));
        using var browser = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://one.example.test/api/auth/"), HandleCookies = false
        });
        var input = new { email = $"{Guid.NewGuid()}@example.test", name = "Test", password = Guid.NewGuid().ToString() };
        foreach (var path in new[] { "sign-up/email", "sign-in/email", "request-password-reset" })
        {
            using var missing = await browser.PostAsJsonAsync(path, input, ct);
            missing.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
            (await missing.Content.ReadAsStringAsync(ct)).ShouldContain("MISSING_RESPONSE");
            missing.Headers.Contains("Set-Cookie").ShouldBeFalse();
        }
        var username = await browser.PostAsJsonAsync("sign-in/username", new { username = "example", input.password }, ct);
        (await username.Content.ReadAsStringAsync(ct)).ShouldContain("MISSING_RESPONSE");
        browser.DefaultRequestHeaders.Add("x-captcha-response", "rejected");
        (await browser.PostAsJsonAsync("sign-up/email", input, ct)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        browser.DefaultRequestHeaders.Remove("x-captcha-response");
        browser.DefaultRequestHeaders.Add("x-captcha-response", "accepted");
        (await browser.PostAsJsonAsync("sign-up/email", input, ct)).EnsureSuccessStatusCode();
    }
}
