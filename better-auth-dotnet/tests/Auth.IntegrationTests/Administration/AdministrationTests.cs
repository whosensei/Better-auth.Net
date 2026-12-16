using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Credentials;

namespace Auth.IntegrationTests;

public partial class AdministrationTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private const string Root = "/api/platform/tenants";
    private const string Password = "new-user-password";
    private readonly string email = $"{Guid.NewGuid():N}@example.test";
    private readonly string slug = "company-" + Guid.NewGuid().ToString("N");
    private string Target => $"{Root}/{slug}";
    private string Invitations => Target + "/invitations";
    private object Registration => new { email, password = Password, name = "Uma" };
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private static Task<HttpResponseMessage> Post(HttpClient client, string route, object? payload = null) =>
        client.PostAsJsonAsync(route, payload ?? new { }, Cancellation);

    private static string Cookie(HttpResponseMessage response) =>
        response.Headers.GetValues("Set-Cookie").Single().Split(';')[0];

    private static async Task<JsonElement> Body(HttpResponseMessage response)
    {
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
    }

    private async Task<HttpClient> CreateTenant(string registrationMode = "invitation-only")
    {
        var admin = fixture.Client("admin");
        var login = await Post(admin, "/api/platform/sign-in/email",
            new { email = "owner@example.test", password = "platform-test-password" });
        admin.DefaultRequestHeaders.Add("Cookie", Cookie(login));
        (await Post(admin, Root, new { slug, registrationMode })).EnsureSuccessStatusCode();
        return admin;
    }

    private string Latest => fixture.Inbox.Latest(slug, email, CredentialPurpose.Invitation);
    private Task<HttpResponseMessage> Accept(HttpClient client, string token) =>
        Post(client, "invitations/accept", new { token, password = Password, name = "Uma",
            email = "wrong@example.test", isExternal = false, externalType = "superadmin" });
}
