namespace Auth.Social;

internal sealed class SocialStartHandler(TenantProviders providers,
    SocialFlow flow, ISocialRegistration invitations)
{
    internal async Task<AuthResult<SocialRedirect>> HandleAsync(StartSocialLogin request, IPluginClient client)
    {
        var provider = providers.Find(request.Provider);
        if (provider == null) return new(403, null);
        client.Audit.Provider = provider.Name;
        if (request.Link) client.Audit.Action = "social.link-start";
        string? invitationHash = null;
        if (request.InvitationToken != null)
        {
            if (request.Link || request.InvitationToken.Length != OpaqueToken.Length) return new(400, null);
            invitationHash = OpaqueToken.Hash(request.InvitationToken);
            if (!await invitations.HasInvitationAsync(invitationHash, client.Cancellation)) return new(400, null);
        }
        Guid? sessionId = null;
        if (request.Link)
        {
            var (owner, error) = await client.ConfirmAsync(request.CurrentPassword, passwordRequired: false);
            if (owner == null) return error!.As<SocialRedirect>();
            sessionId = (await client.CurrentAsync())!.Id;
        }
        return new(200, new SocialRedirect(await flow.BeginAsync(provider, client, sessionId, invitationHash)));
    }
}
