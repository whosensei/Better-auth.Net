using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Credentials;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class CredentialTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;
    private const string Password = "first-password";
    private const string Changed = "updated-password";
    private readonly string email = $"{Guid.NewGuid():N}@example.test";

    private static async Task<HttpStatusCode> Post(HttpClient client, string route, object body)
    {
        using var response = await client.PostAsJsonAsync(route, body, Cancellation);
        return response.StatusCode;
    }

    private async Task Register(HttpClient client)
    {
        using var response = await client.PostAsJsonAsync("sign-up/email",
            new { name = "Alex", email, password = Password }, Cancellation);
        response.EnsureSuccessStatusCode();
        client.DefaultRequestHeaders.Add("Cookie", response.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
    }

    private async Task<string> RequestReset(HttpClient client)
    {
        (await Post(client, "request-password-reset", new { email })).ShouldBe(HttpStatusCode.OK);
        return fixture.Inbox.Latest("one", email, CredentialPurpose.ResetPassword);
    }
}
