namespace Auth.TwoFactor;

internal sealed class SendOtpHandler(
    IFactorStore store,
    IPluginTransactions transactions,
    ChallengeAccess access,
    EmailChallenge email,
    TimeProvider clock)
{
    internal async Task<AuthResult<OtpDelivery>> HandleAsync(SendOtpRequest request, IPluginClient client)
    {
        var cancellation = client.Cancellation;
        await using var transaction = await transactions.BeginAsync(cancellation);
        var (state, error) = await access.LockAsync(request.Challenge, client);
        if (state == null) return error!.As<OtpDelivery>();
        client.Audit.UserId = state.UserId;
        if (!email.Available(state.User)) return new(403, null);

        var now = clock.GetUtcNow();
        if (EmailChallenge.CoolingDown(state, now)) return new(429, null);
        var code = email.Prepare(state, now);
        if (!await store.SaveAsync(state, cancellation)) return new(409, null);
        await transaction.CommitAsync(cancellation);

        // Never hold a database lock while the host contacts the email provider.
        return await email.DeliverAsync(state, code, cancellation)
            ? new(200, new OtpDelivery(true, email.ExpiresAt(state)))
            : new(503, null);
    }
}
