using Auth.Core.Credentials;
using Auth.Core.Security;

namespace Auth.AspNetCore;

internal sealed class AuthProtection(IEnumerable<ISecurityGuard> guards, IEnumerable<ICaptchaVerifier> verifiers, Auth.SqlServer.AuthDb db)
{
    private readonly ISecurityGuard? guard = guards.SingleOrDefault();

    internal Task<AuthFailure?> CheckNewPasswordAsync(string? password, CancellationToken cancellation) =>
        CredentialPolicy.AcceptsPassword(password)
            ? ScreenAsync(password!, cancellation)
            : Task.FromResult<AuthFailure?>(new(400));

    internal bool SupportsPasswordPolicy => guard != null;
    internal bool RequiresRotation => guard?.RequiresRotation == true;
    internal bool IsExpired(DateTimeOffset changedAt) => guard?.IsExpired(changedAt) == true;

    internal static AuthFailure Expired() => new(403, "PASSWORD_EXPIRED");
    internal static AuthFailure Reused() => new(400, "PASSWORD_REUSED");

    internal Task<AuthFailure?> ScreenAsync(string password, CancellationToken cancellation) =>
        CheckAsync(guard?.ScreenAsync(password, cancellation));

    internal Task<AuthFailure?> ReservePasswordAsync(string email, CancellationToken cancellation) =>
        CheckAsync(guard?.ReservePasswordAsync(email, cancellation));

    internal Task ClearFailuresAsync(string email, CancellationToken cancellation) =>
        guard?.ClearFailuresAsync(email, cancellation) ?? Task.CompletedTask;

    internal async Task<AuthFailure?> LimitAsync(OperationContext client, string? recipient, AuthOperation? operation = null)
    {
        try
        {
            return await CheckRequestAsync(client, recipient, operation);
        }
        catch (CounterUnavailableException)
        {
            return new(503, "SECURITY_COUNTER_UNAVAILABLE");
        }
    }

    private async Task<AuthFailure?> CheckRequestAsync(OperationContext client, string? recipient, AuthOperation? operation)
    {
        var limited = await CheckAsync(guard?.LimitAsync(new SecurityRequest(client.Address, operation?.Route ?? client.Route,
            operation?.Write ?? client.Write, operation is { Audience: not Audience.Tenant },
            operation?.Route.StartsWith("/phone-number/", StringComparison.Ordinal) == true
                ? recipient : AccountEmail.Normalize(recipient)), client.Cancellation));
        if (limited != null || !client.IsWeb || operation is { Audience: not Audience.Tenant } ||
            verifiers.SingleOrDefault() is not { } verifier || db.Current == null) return limited;

        var route = operation?.Route ?? client.Route;
        if (operation == null && route.StartsWith("/api/auth/", StringComparison.Ordinal))
            route = route["/api/auth".Length..];
        return await CheckAsync(verifier.VerifyAsync(db.Current.Slug, route, client.CaptchaResponse,
            client.Address, client.Cancellation));
    }

    private static async Task<AuthFailure?> CheckAsync(Task<SecurityDenial?>? check) =>
        check != null && await check is { } denial ? new(denial.Status, denial.Code, denial.RetryAfter) : null;
}
