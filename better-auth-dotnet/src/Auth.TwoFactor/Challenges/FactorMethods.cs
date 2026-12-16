namespace Auth.TwoFactor;

internal sealed record FactorMethods(bool Totp, bool Email, bool Recovery)
{
    internal static FactorMethods Resolve(TwoFactorPolicy policy, bool hasAuthenticator, bool emailAvailable,
        bool hasRecoveryCodes) => new(policy.AllowTotp && hasAuthenticator, policy.AllowEmail && emailAvailable,
            policy.AllowRecoveryCodes && hasRecoveryCodes);

    internal static FactorMethods ForChallenge(TwoFactorPolicy policy, FactorState state, EmailChallenge email) =>
        Resolve(policy, state.ProtectedSecret != null, email.Available(state.User),
            state.Operation != ChallengeOperation.Enroll && state.RecoveryHashes.Length > 0);

    // Keep Better Auth's method names separate from the existing .NET default method field.
    internal IEnumerable<string> Names
    {
        get
        {
            if (Totp) yield return "totp";
            if (Email) yield return "otp";
        }
    }

    internal string? Default => Totp ? "totp" : Email ? "email" : Recovery ? "recovery" : null;
}
