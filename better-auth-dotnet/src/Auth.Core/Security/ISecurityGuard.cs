using System.Net;

namespace Auth.Core.Security;

/// <summary>Validated operation metadata for request accounting.</summary>
public sealed record SecurityRequest(IPAddress? Address, string Route, bool Write, bool Management, string? Recipient);

/// <summary>Policy denial with an optional retry delay in seconds.</summary>
public sealed record SecurityDenial(int Status, string Code, int? RetryAfter = null)
{
    /// <summary>Rate limit reached.</summary>
    public static SecurityDenial Limited(int seconds) => new(429, "TOO_MANY_REQUESTS", seconds);
}

/// <summary>Optional security checks scoped to a single authentication operation.</summary>
public interface ISecurityGuard
{
    /// <summary>Whether password rotation is enabled.</summary>
    bool RequiresRotation { get; }
    /// <summary>Check the last successful password change against policy.</summary>
    bool IsExpired(DateTimeOffset changedAt);
    /// <summary>Check request and delivery budgets.</summary>
    Task<SecurityDenial?> LimitAsync(SecurityRequest request, CancellationToken cancellation);
    /// <summary>Reserve a credential attempt before password verification.</summary>
    Task<SecurityDenial?> ReservePasswordAsync(string email, CancellationToken cancellation);
    /// <summary>Clear failures on successful authentication or reset.</summary>
    Task ClearFailuresAsync(string email, CancellationToken cancellation);
    /// <summary>Check a candidate password before storage.</summary>
    Task<SecurityDenial?> ScreenAsync(string password, CancellationToken cancellation);
}
