namespace Auth.Social;

internal sealed class LinkedAccountsHandler(ISocialStore store, IPluginTenant tenant,
    TenantProviders providers, GrantProtection protection, IPluginTransactions transactions)
{
    internal async Task<AuthResult<IReadOnlyList<ProviderAccount>>> ListAsync(IPluginClient client)
    {
        var session = await client.CurrentAsync();
        if (session == null) return new(401, null);
        var accounts = await store.ListAsync(session.User.Id, client.Cancellation);
        return new(200, accounts.Select(a =>
        {
            var provider = providers.Find(a.Provider);
            var grant = provider == null ? null : protection.Open(provider, tenant.Id, a.SubjectHash,
                a.UserId.ToString("N"), a.ProtectedGrant);
            return new ProviderAccount(a.AccountId, a.Provider, a.LinkedAt, grant?.Scopes ?? []);
        }).ToArray());
    }

    internal async Task<AuthResult<Confirmation>> UnlinkAsync(UnlinkRequest input, IPluginClient client)
    {
        if (input.AccountId == Guid.Empty) return new(400, null);
        var (owner, error) = await client.ConfirmAsync(input.CurrentPassword, passwordRequired: false);
        if (owner == null) return error!.As<Confirmation>();
        var ct = client.Cancellation;
        await using var transaction = await transactions.BeginAsync(ct);
        if (!await store.ReserveOwnerAsync(owner, ct)) return new(409, null);
        var accounts = await store.ListAsync(owner.Id, ct);
        var account = accounts.SingleOrDefault(x => x.AccountId == input.AccountId);
        if (account == null) return new(404, null);
        client.Audit.Provider = account.Provider;
        client.Audit.ResourceId = account.AccountId;
        if (!(tenant.AllowPassword && owner.HasPassword) &&
            !accounts.Any(a => a != account && providers.Find(a.Provider) != null))
            return new(409, null, "LAST_SIGN_IN_METHOD");
        await store.UnlinkAsync(account, ct);
        await transaction.CommitAsync(ct);
        client.ClearSession();
        return new(200, new Confirmation());
    }
}
