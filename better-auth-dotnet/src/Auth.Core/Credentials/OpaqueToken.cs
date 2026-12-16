using System.Security.Cryptography;
using System.Text;

namespace Auth.Core.Credentials;

/// <summary>Random opaque credentials and their storage fingerprints.</summary>
public static class OpaqueToken
{
    /// <summary>Hexadecimal token length.</summary>
    public const int Length = 64;

    /// <summary>Create a cryptographically random token.</summary>
    public static string Generate() => Convert.ToHexString(RandomNumberGenerator.GetBytes(Length / 2));

    /// <summary>Compute a SHA-256 fingerprint.</summary>
    public static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}
