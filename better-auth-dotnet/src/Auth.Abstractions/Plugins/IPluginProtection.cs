namespace Auth.Abstractions.Plugins;

/// <summary>Authenticated encryption bound to the ordered purpose segments, including tenant and owner.</summary>
public interface IPluginProtection
{
    /// <summary>Protect a secret for exactly this context.</summary>
    string Seal(string value, params string[] purposes);
    /// <summary>Return null when authentication fails or the key is unavailable.</summary>
    string? Open(string value, params string[] purposes);
}
