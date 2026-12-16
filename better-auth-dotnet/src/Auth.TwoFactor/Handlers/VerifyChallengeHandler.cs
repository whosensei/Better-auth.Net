namespace Auth.TwoFactor;

internal sealed class VerifyChallengeHandler(
    IFactorStore store,
    IPluginTransactions transactions,
    TenantFactorSettings settings,
    ChallengeAccess access,
    TimeProvider clock,
    FactorVerifier verifier,
    ChallengeCompletion completion)
{
    internal async Task<AuthResult<SignInOutcome>> HandleAsync(VerifyChallengeRequest request, IPluginClient client)
    {
        if (request.Code is not { Length: > 0 and <= 32 })
            return new(400, null);

        await using var transaction = await transactions.BeginAsync(client.Cancellation);
        var (state, error) = await access.LockAsync(request.Challenge, client);
        if (state == null) return error!.As<SignInOutcome>();
        if (request.DisableSession && (state.Operation != ChallengeOperation.SignIn ||
            request.Code.Length != 32 || request.TrustDevice)) return new(400, null);
        client.Audit.UserId = state.UserId;
        client.Audit.Action = "two-factor." + state.Operation;
        var now = clock.GetUtcNow();
        if (verifier.Verify(state, request, now))
        {
            client.Audit.Details = request.Code.Length == 32 ? "Recovery code" :
                request.Method is "email" or "otp" ? "Email OTP" :
                request.Method == "totp" ? "Authenticator" : "Default factor";
            var result = await completion.CompleteAsync(state, request.TrustDevice && request.Code.Length != 32, request.DisableSession, client);
            if (result.IsSuccess)
                await transaction.CommitAsync(client.Cancellation);
            return result;
        }

        AttemptLimit.Reject(state, settings.Policy, now);
        if (!await store.SaveAsync(state, client.Cancellation)) return new(401, null);
        await transaction.CommitAsync(client.Cancellation);
        return AttemptLimit.IsLocked(state, settings.Policy, now) || state.ChallengeHash == null ? new(429, null) : new(401, null);
    }
}
