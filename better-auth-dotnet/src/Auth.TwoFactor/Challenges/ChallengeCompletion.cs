namespace Auth.TwoFactor;

internal sealed class ChallengeCompletion(IFactorStore store, TrustedDevice devices, TenantFactorSettings settings, RecoveryCodes recovery)
{
    internal async Task<AuthResult<SignInOutcome>> CompleteAsync(FactorState state, bool remember, bool disableSession, IPluginClient client)
    {
        var operation = state.Operation;
        var user = state.User;
        string[]? codes = null;
        bool? enrollment = null;
        if (operation == ChallengeOperation.Enroll)
        {
            codes = recovery.Replace(state, settings.Policy.AllowRecoveryCodes ? settings.Policy.RecoveryCodeCount : 0);
            if (codes.Length == 0) codes = null;
            enrollment = true;
        }
        else if (operation == ChallengeOperation.Disable)
        {
            enrollment = false;
            state.ProtectedSecret = null;
            state.RecoveryHashes = [];
            state.ProtectedRecoveryCodes = [];
        }

        state.SourceSessionId = null;
        state.ChallengeHash = null;
        state.ProtectedEmailCode = null;
        state.Operation = null;
        state.LockedUntil = null;
        state.FailedAttempts = 0;

        if (!await store.SaveAsync(state, client.Cancellation, enrollment)) return new(401, null);
        if (operation == ChallengeOperation.Verify || disableSession)
            return new(200, new SignInOutcome(user.Profile));

        var result = await client.CompleteAsync(user.Id, codes, state.SocialProvider);
        if (result.IsSuccess)
        {
            if (operation == ChallengeOperation.Disable)
                TrustedDevice.Clear(client.State);
            if (operation == ChallengeOperation.SignIn && remember && settings.Policy.DeviceLifetime > TimeSpan.Zero)
            {
                devices.Remember(client.State, user);
                client.Audit.Details += ", device remembered";
            }
        }
        return result;
    }
}
