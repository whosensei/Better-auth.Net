using System.Security.Cryptography;
using System.Text;

namespace Auth.Security;

internal static class CounterKey
{
    internal static string Hash(string key) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
}
