using System.Net;

namespace Auth.Abstractions;

/// <summary>For non-web callers only. Bind a fresh DI scope once before calling any services.
/// Web callers use the current HTTPS request. Never share a scope between clients.</summary>
public interface IAuthContext
{
    /// <summary>Start a tenant client with no authenticated identity.</summary>
    void UseTenant(string slug, IPAddress clientAddress);
    /// <summary>Start a platform client. Administrative operations still require platform sign-in.</summary>
    void UsePlatform(IPAddress clientAddress);
}
