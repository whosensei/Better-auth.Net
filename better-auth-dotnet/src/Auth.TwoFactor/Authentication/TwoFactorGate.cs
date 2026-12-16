namespace Auth.TwoFactor;

internal sealed class TwoFactorGate(TenantFactorSettings settings, TrustedDevice devices, ChallengeIssuer issuer)
    : ITwoFactorGate
{
    public bool Supports(bool? required, bool? totp, bool? email)
    {
        var defaults = settings.Defaults;
        return !(required ?? defaults.Required) || (totp ?? defaults.AllowTotp) || (email ?? defaults.AllowEmail);
    }

    public bool Required => settings.Policy.Required;
    public bool RequiresVerifiedEmail => Required && !settings.Policy.AllowTotp && settings.Policy.AllowEmail;

    public async Task<AuthResult<SignInOutcome>?> ChallengeAsync(PluginUser user, IPluginState client, string? socialProvider)
    {
        if (user.TwoFactorEnabled && devices.IsTrusted(client, user))
        {
            client.Audit.Details = "Trusted device";
            return null;
        }

        var operation = user.TwoFactorEnabled ? ChallengeOperation.SignIn : ChallengeOperation.Enroll;
        return await issuer.BeginAsync(user, operation, client.Cancellation, socialProvider: socialProvider);
    }
}
