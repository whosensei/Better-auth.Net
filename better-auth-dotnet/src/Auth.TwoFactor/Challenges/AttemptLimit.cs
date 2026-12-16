namespace Auth.TwoFactor;

internal static class AttemptLimit
{
    internal static bool IsLocked(FactorState state, TwoFactorPolicy policy, DateTimeOffset now) =>
        policy.AccountLockoutEnabled && state.LockedUntil > now;

    internal static void Reject(FactorState state, TwoFactorPolicy policy, DateTimeOffset now)
    {
        if (++state.ChallengeFailures >= policy.ChallengeAttemptLimit)
        {
            state.ChallengeHash = null;
            state.ProtectedEmailCode = null;
        }
        if (!policy.AccountLockoutEnabled || ++state.FailedAttempts < policy.AttemptLimit)
            return;
        state.LockedUntil = now.Add(policy.LockDuration);
        state.FailedAttempts = 0;
        state.ChallengeHash = null;
        state.ProtectedEmailCode = null;
    }
}
