using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class SecurityTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private const string Password = "new-password-for-fixture";
    private readonly string email = $"{Guid.NewGuid():N}@example.test";
    private static CancellationToken Cancel => TestContext.Current.CancellationToken;
    private object Registration(string password) => new { name = "Casey", email, password };

    private static Task<HttpResponseMessage> Post(HttpClient client, string path, object data) =>
        client.PostAsJsonAsync(path, data, Cancel);

    private Task<HttpResponseMessage> Login(HttpClient client, string password = Password) =>
        Post(client, "sign-in/email", new { email, password });

    private async Task Register(HttpClient client)
    {
        var registration = await Post(client, "sign-up/email", Registration(Password));
        registration.EnsureSuccessStatusCode();
        client.DefaultRequestHeaders.Add("Cookie", registration.Headers.GetValues("Set-Cookie").Single().Split(';')[0]);
    }

    private static async Task ExpectCode(HttpResponseMessage result, string code)
    {
        result.StatusCode.ShouldBe(code == "PASSWORD_COMPROMISED" ? HttpStatusCode.BadRequest : HttpStatusCode.ServiceUnavailable);
        (await result.Content.ReadFromJsonAsync<JsonElement>(Cancel)).GetProperty("code").GetString().ShouldBe(code);
    }
}
