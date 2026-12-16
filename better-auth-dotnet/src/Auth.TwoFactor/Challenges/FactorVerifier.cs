namespace Auth.TwoFactor;

internal sealed class FactorVerifier(FactorProtection protection, EmailChallenge email, TenantFactorSettings settings)
{
    internal bool Verify(FactorState state, VerifyChallengeRequest request, DateTimeOffset now)
    {
        var methods = FactorMethods.ForChallenge(settings.Policy, state, email);
        var code = request.Code!;
        var method = request.Method ?? (code.Length == 32 ? "recovery" : methods.Default);
        switch (method)
        {
            case "recovery" when methods.Recovery:
                return RecoveryCodes.Consume(state, code);
            case "email" or "otp" when methods.Email:
                if (!email.Verify(state, code, now)) return false;
                // An unconfirmed QR secret must never become an enrolled authenticator.
                if (state.Operation == ChallengeOperation.Enroll)
                    state.ProtectedSecret = null;
                return true;
            case "totp" when methods.Totp:
                var secret = protection.Open(state.User, "totp", state.ProtectedSecret!);
                if (secret == null) return false;
                var step = AuthenticatorCodes.Verify(secret, code, now, state.LastAcceptedStep, settings.Policy);
                if (step == null) return false;
                state.LastAcceptedStep = step.Value;
                return true;
            default:
                return false;
        }
    }
}
