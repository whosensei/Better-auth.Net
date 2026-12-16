namespace Auth.TwoFactor;

internal sealed class ChallengeAccess(IFactorStore store, TenantFactorSettings settings, IPluginTenant tenant,
    IEnumerable<ISignInPolicy> providers, TimeProvider clock)
{
    // Sending and verification share the same exclusive challenge reservation until commit.
    internal async Task<(FactorState? State, AuthFailure? Error)> LockAsync(string? token, IPluginClient client)
    {
        if (token is not { Length: OpaqueToken.Length })
            return (null, new(400));

        var state = await store.LockChallengeAsync(OpaqueToken.Hash(token), client.Cancellation);
        var now = clock.GetUtcNow();
        if (state == null || state.User.SuspendedUntil > now || state.ExpiresAt <= now || state.CredentialVersion != state.User.CredentialVersion ||
            ((tenant.RequireVerifiedEmail || (settings.Policy.Required && !settings.Policy.AllowTotp))
                && !state.User.EmailVerified))
            return (null, new(401));

        if (state.SourceSessionId is Guid source &&
            (client.HasAuthorization || (await client.CurrentAsync())?.Id != source))
            return (null, new(401));

        if (state.SocialProvider is { } provider
            ? !providers.Any(policy => policy.EnabledHashes.Contains(provider))
            : !tenant.AllowPassword)
            return (null, new(401));

        if (state.Operation == ChallengeOperation.Disable && settings.RequiredFor(state.SocialProvider))
            return (null, new(403));
        if (AttemptLimit.IsLocked(state, settings.Policy, now))
            return (null, new(429));
        return (state, null);
    }
}
