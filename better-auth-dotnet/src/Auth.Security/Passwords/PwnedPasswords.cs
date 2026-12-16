using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Auth.Security;

internal static class PwnedPasswords
{
    internal static async Task<bool> ContainsAsync(HttpClient client, string password, CancellationToken cancellation)
    {
        // SHA-1 is required for the range protocol only. Credential storage uses ASP.NET Core Identity.
        var digest = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(password)));
        using var response = await client.GetAsync(digest[..5], cancellation);
        response.EnsureSuccessStatusCode();
        var range = await response.Content.ReadAsStringAsync(cancellation);
        return Parse(range, digest[5..]);
    }

    internal static bool Parse(string range, string suffix)
    {
        using var reader = new StringReader(range);
        var found = false;
        var entries = 0;
        while (reader.ReadLine() is { } line)
        {
            if (line.Length < 37 || line[35] != ':' || !line[..35].All(char.IsAsciiHexDigit) ||
                (line.Length > 37 && line[36] == '0') ||
                !long.TryParse(line.AsSpan(36), NumberStyles.None, CultureInfo.InvariantCulture, out var count))
                throw new InvalidDataException("Invalid password range response.");
            entries++;
            if (count > 0 && line.AsSpan(0, 35).Equals(suffix, StringComparison.OrdinalIgnoreCase))
                found = true;
        }
        if (entries == 0) throw new InvalidDataException("Empty password range response.");
        return found;
    }
}
