namespace Auth.TwoFactor;

internal sealed class TotpHandler(IFactorStore store, FactorOwner owner, TenantFactorSettings settings,
    FactorProtection protection, TimeProvider clock)
{
    internal async Task<AuthResult<TotpProvisioning>> ProvisionAsync(FactorConfirmation input, IPluginClient client)
    {
        var (user, error) = await owner.ConfirmAsync(client, input.CurrentPassword);
        if (user == null) return error!.As<TotpProvisioning>();
        if (!settings.Policy.AllowTotp) return new(403, null);
        var state = await store.FindAsync(user.Id, client.Cancellation);
        if (state?.ProtectedSecret == null) return new(409, null, "TOTP_NOT_CONFIGURED");
        if (!user.TwoFactorEnabled && (state.Operation != ChallengeOperation.Enroll || state.ChallengeHash == null ||
            state.CredentialVersion != user.CredentialVersion || state.ExpiresAt <= clock.GetUtcNow() ||
            state.SourceSessionId != (await client.CurrentAsync())!.Id)) return new(409, null);
        var secret = protection.Open(user, "totp", state.ProtectedSecret);
        if (secret == null) return new(409, null, "TOTP_UNAVAILABLE");
        var uri = AuthenticatorCodes.ProvisioningUri(settings.Issuer, user.Email, secret, settings.Policy);
        return new(200, new(uri, AuthenticatorCodes.QrImage(uri)));
    }
}
