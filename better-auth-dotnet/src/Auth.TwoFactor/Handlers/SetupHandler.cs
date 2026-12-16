namespace Auth.TwoFactor;

internal sealed class SetupHandler(
    TenantFactorSettings settings,
    EmailChallenge email,
    IFactorStore store,
    FactorOwner confirmation,
    ChallengeIssuer issuer)
{
    internal async Task<AuthResult<AvailableFactors>> MethodsAsync(IPluginClient client)
    {
        var session = await client.CurrentAsync();
        if (session == null) return new(401, null);
        var methods = FactorMethods.Resolve(settings.Policy, true, email.Available(session.User), false);
        var enabled = session.User.TwoFactorEnabled;
        var hasAuthenticator = enabled && settings.Policy.AllowTotp &&
            (await store.FindAsync(session.User.Id, client.Cancellation))?.ProtectedSecret != null;
        return new(200, new AvailableFactors(methods.Names.ToArray(), settings.RequiredFor(session.SocialProvider),
            hasAuthenticator, enabled && settings.Policy.AllowRecoveryCodes,
            settings.Policy.AllowPasswordless && !session.User.HasPassword));
    }

    internal async Task<AuthResult<SignInOutcome>> EnableAsync(SetupRequest request, IPluginClient client)
    {
        if (request.Method is not ("email" or "otp" or "totp"))
            return new(400, null);
        var (user, error) = await confirmation.ConfirmAsync(client, request.CurrentPassword);
        if (user == null) return error!.As<SignInOutcome>();
        var method = request.Method == "otp" ? "email" : request.Method;
        var source = (await client.CurrentAsync())!;
        return await issuer.BeginAsync(user, ChallengeOperation.Enroll, client.Cancellation, method,
            source.SocialProvider, source.Id);
    }

    internal async Task<AuthResult<SignInOutcome>> BeginVerificationAsync(IPluginClient client)
    {
        if (client.HasAuthorization || await client.CurrentAsync() is not { } source)
            return new(401, null);
        if (!source.User.TwoFactorEnabled) return new(409, null);
        return await issuer.BeginAsync(source.User, ChallengeOperation.Verify, client.Cancellation,
            socialProvider: source.SocialProvider, sourceSessionId: source.Id);
    }

    internal async Task<AuthResult<SignInOutcome>> DisableAsync(SetupRequest request, IPluginClient client)
    {
        if (settings.RequiredFor((await client.CurrentAsync())?.SocialProvider))
            return new(403, null);
        var (user, error) = await confirmation.ConfirmAsync(client, request.CurrentPassword);
        if (user == null) return error!.As<SignInOutcome>();
        if (!user.TwoFactorEnabled)
            return new(409, null);
        var source = (await client.CurrentAsync())!;
        return await issuer.BeginAsync(user, ChallengeOperation.Disable, client.Cancellation,
            socialProvider: source.SocialProvider, sourceSessionId: source.Id);
    }
}
