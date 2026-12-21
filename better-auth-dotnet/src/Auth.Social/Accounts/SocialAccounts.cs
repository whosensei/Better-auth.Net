namespace Auth.Social;

internal sealed class SocialAccounts(IProvisioningPipeline provisioning, ISocialStore store, IPluginTenant tenant, IPluginTransactions transactions,
    MailboxConfirmation mailbox, ISocialRegistration registration, GrantProtection grants, TimeProvider clock)
{
    internal async Task<AuthResult<SignInOutcome>> CompleteAsync(Provider provider, SocialFlowState flow,
        SocialIdentity identity, IPluginClient client)
    {
        client.Audit.Provider = provider.Name;
        var ct = client.Cancellation;
        var (account, user) = await store.FindAsync(provider.Name, identity.SubjectHash, ct);
        if (flow.LinkSessionId is { } sessionId)
            return await LinkAsync(provider, identity, client, sessionId, account != null);

        if (flow.InvitationHash != null && user != null) return new(409, null);
        if (user == null)
        {
            if (provider.Generic?.DisableSignUp == true || identity.Email == null) return new(403, null);
            if (provider.Generic?.DisableImplicitSignUp == true && flow.InvitationHash == null &&
                flow.SubjectHash == null && flow.ConfigurationHash != provider.SignUpHash)
                return new(403, null, "SIGN_UP_REQUIRED");
            var error = await registration.CheckAsync(identity.Email, flow.InvitationHash, ct);
            if (error != null) return error.As<SignInOutcome>();
            if (!identity.Verified && flow.InvitationHash == null)
                return await mailbox.SendAsync(provider, identity, client);

            var name = string.IsNullOrWhiteSpace(identity.Name)
                ? identity.Email[..Math.Min(200, identity.Email.Length)] : identity.Name;
            var input = new ProvisioningRequest(tenant.Id, ProvisioningSource.Social, identity.Email, name, provider.Name);
            return await provisioning.RunAsync<SignInOutcome>(input, null, async displayName =>
            {
                var result = await registration.RegisterAsync(identity.Email, displayName, ct);
                if (result.Value is not { } created)
                    return (Guid.Empty, new AuthResult<SignInOutcome>(result.StatusCode, null, result.ErrorCode));
                client.Audit.Action = "social.register";
                store.Add(Connection(provider, identity, created.Id));
                return (created.Id, await client.StartAsync(created.Id, provider.ConfigurationHash, provider.Policy.RequireMfa));
            }, ct);
        }

        if (!user.EmailVerified && tenant.RequireVerifiedEmail) return new(403, null);
        if (account != null && identity.Grant is { } next)
        {
            var owner = user.Id.ToString("N");
            var previous = grants.Open(provider, tenant.Id, identity.SubjectHash, owner, account.ProtectedGrant);
            store.UpdateGrant(account, grants.Seal(provider, tenant.Id, identity.SubjectHash, owner,
                next.WithPrevious(previous)));
        }
        return await client.StartAsync(user.Id, provider.ConfigurationHash, provider.Policy.RequireMfa);
    }

    private ProviderLink Connection(Provider provider, SocialIdentity identity, Guid userId) =>
        new(Guid.NewGuid(), userId, provider.Name, identity.SubjectHash, clock.GetUtcNow(),
            grants.Seal(provider, tenant.Id, identity.SubjectHash, userId.ToString("N"), identity.Grant));

    private async Task<AuthResult<SignInOutcome>> LinkAsync(Provider provider, SocialIdentity identity,
        IPluginClient client, Guid sessionId, bool alreadyLinked)
    {
        client.Audit.Action = "social.link";
        var current = await client.CurrentAsync();
        if (client.HasAuthorization || current?.Id != sessionId) return new(401, null);
        if (alreadyLinked) return new(409, null);
        if (!string.Equals(current.User.Email, identity.Email, StringComparison.OrdinalIgnoreCase))
            return new(403, null, "EMAIL_DOES_NOT_MATCH");
        if (!identity.Verified) return await mailbox.SendAsync(provider, identity, client, sessionId);

        var ct = client.Cancellation;
        await using var transaction = await transactions.BeginAsync(ct, repeatableRead: true);
        if (!await client.IsActiveAsync(current)) return new(401, null);
        var connection = Connection(provider, identity, current.User.Id);
        store.Add(connection);
        await store.SaveAsync(ct);
        await transaction.CommitAsync(ct);
        client.Audit.ResourceId = connection.AccountId;
        return new(200, new SignInOutcome(Linked: true));
    }
}
