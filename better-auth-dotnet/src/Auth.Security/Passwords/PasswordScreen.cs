using Auth.Core.Security;
using System.Security.Cryptography;
using System.Text;

namespace Auth.Security;

internal sealed class PasswordScreen(CurrentPolicy settings, IHttpClientFactory clients)
{
    // Small offline baseline. Hosts supply their own corpus or enable the full range lookup.
    private static readonly HashSet<string> Common = new(StringComparer.OrdinalIgnoreCase)
    {
        "password", "password1", "password123", "password123!", "password1!", "12345678",
        "123456789", "1234567890", "abcdefgh", "qwertyuiop", "qwerty123", "letmein123",
        "iloveyou", "welcome1", "admin123", "changeme", "p@ssw0rd", "passw0rd", "00000000"
    };

    internal static bool BlockedLocally(string password, SecurityPolicy policy) =>
        Common.Contains(password) || policy.BlockedPasswordHashes.Contains(
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(password))));

    internal async Task<SecurityDenial?> CheckAsync(string password, CancellationToken cancellation)
    {
        var policy = settings.Value;
        if (BlockedLocally(password, policy)) return Rejected();
        if (!policy.CheckPwnedPasswords) return null;

        using var client = clients.CreateClient(SecurityExtensions.PasswordClient);
        try
        {
            var compromised = await PwnedPasswords.ContainsAsync(client, password, cancellation);
            return compromised ? Rejected() : null;
        }
        catch (Exception error) when (!cancellation.IsCancellationRequested &&
            error is HttpRequestException or OperationCanceledException or InvalidDataException)
        {
            return new(503, "PASSWORD_CHECK_UNAVAILABLE");
        }
    }

    private static SecurityDenial Rejected() => new(400, "PASSWORD_COMPROMISED");
}
