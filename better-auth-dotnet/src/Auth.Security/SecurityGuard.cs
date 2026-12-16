using Auth.Core.Security;

namespace Auth.Security;

internal sealed class SecurityGuard(RequestLimiter requests, PasswordAttempts attempts, PasswordScreen passwords,
    CurrentPolicy settings, TimeProvider clock)
    : ISecurityGuard
{
    public bool RequiresRotation => settings.Value.PasswordLifetime.HasValue;
    public bool IsExpired(DateTimeOffset changedAt) =>
        settings.Value.IsExpired(changedAt, clock.GetUtcNow());

    public Task<SecurityDenial?> LimitAsync(SecurityRequest request, CancellationToken cancellation) =>
        requests.CheckAsync(request, cancellation);

    public Task<SecurityDenial?> ReservePasswordAsync(string email, CancellationToken cancellation) =>
        attempts.ReserveAsync(email, cancellation);

    public Task ClearFailuresAsync(string email, CancellationToken cancellation) =>
        attempts.ResetAsync(email, cancellation);

    public Task<SecurityDenial?> ScreenAsync(string password, CancellationToken cancellation) =>
        passwords.CheckAsync(password, cancellation);
}
