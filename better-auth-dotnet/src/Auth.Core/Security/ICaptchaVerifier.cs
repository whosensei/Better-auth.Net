using System.Net;

namespace Auth.Core.Security;

/// <summary>Verifies a browser challenge for a bound tenant operation.</summary>
public interface ICaptchaVerifier
{
    /// <summary>Returns a denial or null when accepted or outside the configured policy.</summary>
    Task<SecurityDenial?> VerifyAsync(string tenant, string route, string? response, IPAddress? address,
        CancellationToken cancellation);
}
