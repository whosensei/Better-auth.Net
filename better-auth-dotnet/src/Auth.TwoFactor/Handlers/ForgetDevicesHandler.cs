namespace Auth.TwoFactor;

internal sealed class ForgetDevicesHandler(IFactorStore store)
{
    internal async Task<AuthResult<Confirmation>> HandleAsync(IPluginClient client)
    {
        var session = await client.CurrentAsync();
        if (session == null) return new(401, null);
        await store.ForgetDevicesAsync(session.User.Id, client.Cancellation);
        TrustedDevice.Clear(client.State);
        return new(200, new Confirmation());
    }
}
