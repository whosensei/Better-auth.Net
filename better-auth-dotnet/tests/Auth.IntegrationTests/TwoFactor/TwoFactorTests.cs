using System.Net.Http.Json;
using System.Text.Json;
using OtpNet;
using Shouldly;

namespace Auth.IntegrationTests;

public partial class TwoFactorTests(AuthFixture fixture) : IClassFixture<AuthFixture>
{
    private const string Password = "factor-test-password";
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;
    private readonly string email = $"{Guid.NewGuid():N}@example.test";

    private Task<HttpResponseMessage> Login(HttpClient client, bool register = false) =>
        client.PostAsJsonAsync(register ? "sign-up/email" : "sign-in/email",
            new { name = "Mira", email, password = Password }, Cancellation);

    private static string Cookie(HttpResponseMessage response, string name = "__Host-better-auth.session_token") =>
        response.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith(name + "=")).Split(';')[0];

    private async Task Register(HttpClient client)
    {
        var response = await Login(client, true);
        response.EnsureSuccessStatusCode();
        client.DefaultRequestHeaders.Add("Cookie", Cookie(response));
    }

    private static async Task<JsonElement> Body(HttpResponseMessage response)
    {
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonElement>(Cancellation);
    }

    private static Task<HttpResponseMessage> Verify(HttpClient client, JsonElement challenge, string code,
        bool trustDevice = false)
    {
        var path = code.Length == 32 ? "verify-backup-code" :
            challenge.GetProperty("method").GetString() == "email" ? "verify-otp" : "verify-totp";
        return client.PostAsJsonAsync("two-factor/" + path,
            new { challenge = challenge.GetProperty("challenge").GetString(), code, trustDevice }, Cancellation);
    }

    private string CurrentCode(string secret) =>
        new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(fixture.Now.UtcDateTime);

    private static Task<HttpResponseMessage> Setup(HttpClient client, string method = "totp", bool disable = false) =>
        client.PostAsJsonAsync(disable ? "two-factor/disable" : "two-factor/enable",
            new { currentPassword = Password, method }, Cancellation);

    private async Task<(string Secret, JsonElement Codes, string Session)> Enroll(HttpClient client)
    {
        await Register(client);
        var setup = await Body(await Setup(client));
        var secret = setup.GetProperty("secret").GetString()!;
        var confirmation = await Verify(client, setup, CurrentCode(secret));
        var data = await Body(confirmation);
        return (secret, data.GetProperty("recoveryCodes"), Cookie(confirmation));
    }
}
