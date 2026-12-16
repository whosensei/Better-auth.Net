namespace Auth.TwoFactor;

internal sealed class ChallengeIssuer(IFactorStore store, TenantFactorSettings settings, TimeProvider clock,
    FactorProtection protection, EmailChallenge email)
{
    internal async Task<AuthResult<SignInOutcome>> BeginAsync(PluginUser user, string operation, CancellationToken cancellation,
        string? enrollmentMethod = null, string? socialProvider = null, Guid? sourceSessionId = null)
    {
        var state = await store.FindAsync(user.Id, cancellation);
        if (state == null)
        {
            if (operation != ChallengeOperation.Enroll)
                return new(401, null);
            state = new FactorState(user);
        }

        var now = clock.GetUtcNow();
        if (AttemptLimit.IsLocked(state, settings.Policy, now))
            return new(429, null);

        string? secret = null;
        if (operation == ChallengeOperation.Enroll)
        {
            if (user.TwoFactorEnabled)
                return new(409, null);
            var selected = enrollmentMethod ?? (settings.Policy.AllowTotp ? "totp" : "email");
            if ((selected == "totp" && !settings.Policy.AllowTotp) || (selected == "email" && !email.Available(user)))
                return new(403, null);
            secret = selected == "totp" ? AuthenticatorCodes.GenerateSecret() : null;
            state.ProtectedSecret = secret == null ? null : protection.Seal(user, "totp", secret);
            state.LastAcceptedStep = -1;
        }

        var challenge = OpaqueToken.Generate();
        state.SourceSessionId = sourceSessionId;
        state.ChallengeFailures = 0;
        state.ChallengeHash = OpaqueToken.Hash(challenge);
        state.CredentialVersion = user.CredentialVersion;
        state.Operation = operation;
        state.SocialProvider = socialProvider;
        state.ExpiresAt = now.Add(settings.Policy.ChallengeLifetime);
        state.ProtectedEmailCode = null;

        var methods = FactorMethods.ForChallenge(settings.Policy, state, email);
        var method = methods.Default;
        if (method == null) return new(403, null);

        string? code = null;
        if (method == "email")
        {
            if (EmailChallenge.CoolingDown(state, now))
                return new(429, null);
            code = email.Prepare(state, now);
        }

        if (!await store.SaveAsync(state, cancellation)) return new(409, null);

        if (code != null && !await email.DeliverAsync(state, code, cancellation))
            return new(503, null);

        var uri = secret == null ? null : AuthenticatorCodes.ProvisioningUri(settings.Issuer, user.Email, secret, settings.Policy);
        return new(200, new Auth.Abstractions.SignInOutcome(TwoFactorRequired: true,
            Challenge: challenge, Operation: operation, Method: method, ExpiresAt: state.ExpiresAt,
            TwoFactorMethods: methods.Names.ToArray(), CanRecover: methods.Recovery,
            CanTrustDevice: operation == ChallengeOperation.SignIn && settings.Policy.DeviceLifetime > TimeSpan.Zero,
            TotpUri: uri, TotpDigits: settings.Policy.TotpDigits, EmailDigits: settings.Policy.EmailDigits,
            Secret: secret, QrCode: uri == null ? null : AuthenticatorCodes.QrImage(uri)));
    }
}
