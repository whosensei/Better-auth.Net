namespace Auth.AspNetCore;

internal static class PolicyValidation
{
    internal static bool Accepts(PolicyUpdate update, bool security, bool mfa, bool email)
    {
        if (!security && (update.PasswordPolicy != null || update.RateLimits != null || update.Screening != null))
            return false;
        if (update.PasswordPolicy is { } password &&
            (password.PasswordLifetimeSeconds is < 1 or > 315360000 ||
             password.PasswordLifetimeSeconds.HasValue && !email ||
             password.FailureLimit is < 1 or > 100 ||
             password.FailureWindowMinutes is < 1 or > 43200 ||
             password.LockDurationMinutes is < 1 or > 43200))
            return false;

        if (update.RateLimits is { } rate &&
            (rate.RequestLimit is < 1 or > 1000000 || rate.SensitiveRequestLimit is < 1 or > 1000000 ||
             rate.DeliveryLimit is < 1 or > 1000000 || rate.RequestWindowSeconds is < 1 or > 2592000))
            return false;

        if (update.Factors is { } factors && (!mfa || factors.TrustedDeviceMinutes is < 0 or > 525600))
            return false;

        if (update.Sessions is not { } sessions || sessions == new SessionLimits()) return true;
        return sessions.LifetimeMinutes is >= 1 and <= 525600 &&
               sessions.MaximumLifetimeMinutes is >= 1 and <= 525600 &&
               sessions.MaximumLifetimeMinutes >= sessions.LifetimeMinutes &&
               sessions.AccessTokenMinutes is >= 1 and <= 1440 &&
               sessions.AccessTokenMinutes <= sessions.LifetimeMinutes &&
               (sessions.RenewalIntervalMinutes == null ||
                sessions.RenewalIntervalMinutes > 0 && sessions.RenewalIntervalMinutes < sessions.LifetimeMinutes);
    }
}
