using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Auth.Core.Credentials;

// Local Playwright transport. The API never serves this directory over HTTP.
internal sealed class LocalTestInbox(IHostEnvironment environment) : ICredentialEmailSender
{
    public async Task SendAsync(CredentialEmail message, CancellationToken cancellationToken)
    {
        var directory = Path.Combine(environment.ContentRootPath, ".test-inbox");
        Directory.CreateDirectory(directory);
        var address = Encoding.UTF8.GetBytes(message.Recipient);
        var key = Convert.ToHexString(SHA256.HashData(address));
        var destination = Path.Combine(directory, $"{message.TenantSlug}-{message.Purpose}-{key}.json");
        var temp = Path.Combine(directory, Path.GetRandomFileName());
        try
        {
            await File.WriteAllTextAsync(temp, JsonSerializer.Serialize(message), cancellationToken);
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
