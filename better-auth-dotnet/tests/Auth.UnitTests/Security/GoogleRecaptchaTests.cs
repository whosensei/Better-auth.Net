using System.Net;
using Auth.Core.Security;
using Auth.Security;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

namespace Auth.UnitTests;

public class GoogleRecaptchaTests
{
    private sealed class Google(string reply) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            request.Method.ShouldBe(HttpMethod.Post);
            request.RequestUri!.AbsoluteUri.ShouldBe("https://www.google.com/recaptcha/api/siteverify");
            (await request.Content!.ReadAsStringAsync(ct)).ShouldBe("secret=test%26key&response=test%2Bproof&remoteip=127.0.0.1");
            return reply switch
            {
                "offline" => throw new HttpRequestException(),
                "timeout" => throw new TaskCanceledException(),
                "error" => new(HttpStatusCode.BadGateway),
                _ => new(HttpStatusCode.OK) { Content = new StringContent(reply) }
            };
        }
    }

    [Theory]
    [InlineData("""{"success":true,"hostname":"studio.test","action":"login","score":0.5}""", null)]
    [InlineData("""{"success":true,"hostname":"studio.test","action":"login","score":0.4}""", 403)]
    [InlineData("""{"success":true,"hostname":"studio.test","action":"reset","score":1}""", 403)]
    [InlineData("""{"success":true,"hostname":"other.test","action":"login","score":1}""", 403)]
    [InlineData("""{"success":true,"hostname":"studio.test","action":"login"}""", 403)]
    [InlineData("""{"success":false}""", 403)]
    [InlineData("offline", 503)]
    [InlineData("timeout", 503)]
    [InlineData("error", 503)]
    [InlineData("invalid", 503)]
    [InlineData("null", 503)]
    public async Task VerifyV3(string reply, int? status)
    {
        var services = new ServiceCollection();
        services.AddGoogleRecaptcha(slug => slug == "studio" ? new()
        {
            SecretKey = "test&key", ExpectedAction = _ => "login",
            AllowedHostnames = ["studio.test"], SendRemoteIp = true
        } : null);
        services.AddHttpClient(GoogleRecaptchaExtensions.ClientName)
            .ConfigurePrimaryHttpMessageHandler(() => new Google(reply));
        using var provider = services.BuildServiceProvider();
        var verifier = provider.GetRequiredService<ICaptchaVerifier>();
        Task<SecurityDenial?> Check(string slug, string route, string? response) =>
            verifier.VerifyAsync(slug, route, response, IPAddress.Loopback, TestContext.Current.CancellationToken);
        (await Check("other", "/sign-in/email", null)).ShouldBeNull();
        (await Check("studio", "/sign-out", null)).ShouldBeNull();
        (await Check("studio", "/request-password-reset", null))!.Status.ShouldBe(400);
        (await Check("studio", "/sign-up/email", "a,b"))!.Status.ShouldBe(403);
        ((await Check("studio", "/sign-in/email", "test+proof"))?.Status).ShouldBe(status);
    }
}
