using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Auth.Core.Credentials;

// Local Playwright transport. The API never serves this directory over HTTP.
internal sealed class LocalTestInbox(IHostEnvironment environment) : ICredentialEmailSender
{
    public Task SendAsync(CredentialEmail message, CancellationToken cancellationToken) =>
        SaveAsync(message.TenantSlug, message.Purpose.ToString(), message.Recipient, message, cancellationToken);

    internal Task SendPhoneAsync(Auth.Passwordless.PhoneMessage message, CancellationToken ct) =>
        SaveAsync(message.TenantSlug, message.PasswordReset ? "PhoneReset" : "PhoneOtp", message.PhoneNumber,
            new { message.TenantSlug, Recipient = message.PhoneNumber, Token = message.Code }, ct);

    private async Task SaveAsync(string tenant, string purpose, string recipient, object payload, CancellationToken cancellationToken)
    {
        var directory = Path.Combine(environment.ContentRootPath, ".test-inbox");
        Directory.CreateDirectory(directory);
        var address = Encoding.UTF8.GetBytes(recipient);
        var key = Convert.ToHexString(SHA256.HashData(address));
        var destination = Path.Combine(directory, $"{tenant}-{purpose}-{key}.json");
        var temp = Path.Combine(directory, Path.GetRandomFileName());
        try
        {
            await File.WriteAllTextAsync(temp, JsonSerializer.Serialize(payload), cancellationToken);
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.Move(temp, destination, overwrite: true);
        }
        finally
        {
            File.Delete(temp);
        }
    }
}
