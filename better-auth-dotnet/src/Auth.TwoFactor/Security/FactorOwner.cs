namespace Auth.TwoFactor;

internal sealed class FactorOwner(TenantFactorSettings settings)
{
    internal async Task<(PluginUser? User, AuthFailure? Error)> ConfirmAsync(IPluginClient client, string? password)
    {
        if (client.HasAuthorization || await client.CurrentAsync() is not { } session)
            return (null, new(401));
        return await client.ConfirmAsync(password, session.User.HasPassword || !settings.Policy.AllowPasswordless);
    }
}
