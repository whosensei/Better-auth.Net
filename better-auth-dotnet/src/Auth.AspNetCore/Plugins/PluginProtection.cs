using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;

namespace Auth.AspNetCore;

internal sealed class PluginProtection(IDataProtectionProvider keys) : IPluginProtection
{
    public string Seal(string value, params string[] purposes) => keys.CreateProtector(purposes).Protect(value);

    public string? Open(string value, params string[] purposes)
    {
        try { return keys.CreateProtector(purposes).Unprotect(value); }
        catch (CryptographicException) { return null; }
    }
}
