namespace Auth.AspNetCore;

/// <summary>External relationships accepted by the host during platform provisioning.</summary>
public sealed class ExternalUserOptions
{
    /// <summary>Register additional stable subtype identifiers through services.Configure.</summary>
    public ISet<string> Types { get; } = new HashSet<string>(StringComparer.Ordinal) { "supplier", "invited" };
}
