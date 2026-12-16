using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Credentials;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class CredentialTests
{
    [Fact]
    public async Task VerificationIsRequiredOnlyForConfiguredTenant()
    {
        using var strict = fixture.Client("verified");
        using var other = fixture.Client("two");
        await Register(other);
        var credentials = new { name = "Alex", email, password = Password };
        using var response = await strict.PostAsJsonAsync("sign-up/email", credentials, Cancellation);
        response.EnsureSuccessStatusCode();
        response.Headers.Contains("Set-Cookie").ShouldBeFalse();
        (await Post(strict, "sign-in/email", credentials)).ShouldBe(HttpStatusCode.Forbidden);
        var initial = fixture.Inbox.Latest("verified", email, CredentialPurpose.VerifyEmail);
        (await Post(strict, "send-verification-email", new { email })).ShouldBe(HttpStatusCode.OK);
        var token = fixture.Inbox.Latest("verified", email, CredentialPurpose.VerifyEmail);
        token.ShouldNotBe(initial);
        (await Post(strict, "verify-email", new { token = initial })).ShouldBe(HttpStatusCode.BadRequest);
        (await Post(other, "verify-email", new { token })).ShouldBe(HttpStatusCode.BadRequest);
        (await Post(strict, "verify-email", new { token })).ShouldBe(HttpStatusCode.OK);
        (await Post(strict, "verify-email", new { token })).ShouldBe(HttpStatusCode.BadRequest);
        (await Post(strict, "sign-in/email", credentials)).ShouldBe(HttpStatusCode.OK);
        var session = await other.GetFromJsonAsync<JsonElement>("get-session", Cancellation);
        session.GetProperty("user").GetProperty("emailVerified").GetBoolean().ShouldBeFalse();
    }
}
