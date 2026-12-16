namespace Auth.Social;

internal sealed class MailboxConfirmation(IPluginTenant tenant, ISocialFlowStore store, TimeProvider clock, SocialFlow flow, GrantProtection grants,
    IEnumerable<ICredentialEmailSender> senders)
{
    internal async Task<AuthResult<SignInOutcome>> SendAsync(Provider provider, SocialIdentity identity, IPluginClient client, Guid? linkSessionId = null)
    {
        if (senders.LastOrDefault() is not { } sender)
            return new(503, null);

        var token = OpaqueToken.Generate();
        var hash = OpaqueToken.Hash(token + flow.Verifier(client));
        var confirmation = new SocialFlowState(tenant.Id, hash, provider.Name, provider.ConfigurationHash,
            OpaqueToken.Generate(), clock.GetUtcNow().AddMinutes(5), LinkSessionId: linkSessionId,
            SubjectHash: identity.SubjectHash, Email: identity.Email, Name: identity.Name,
            ProtectedGrant: grants.Seal(provider, tenant.Id, identity.SubjectHash, hash, identity.Grant));
        await store.AddAsync(confirmation, client.Cancellation);
        try
        {
            await sender.SendAsync(new CredentialEmail(confirmation.TenantId, tenant.Slug, identity.Email!,
                CredentialPurpose.SocialRegistration, token, confirmation.ExpiresAt), client.Cancellation);
            return new(200, new SignInOutcome(SocialVerificationRequired: true));
        }
        catch (Exception) when (!client.Cancellation.IsCancellationRequested)
        {
            await store.RemoveAsync(confirmation.StateHash, client.Cancellation);
            return new(503, null);
        }
    }
}
