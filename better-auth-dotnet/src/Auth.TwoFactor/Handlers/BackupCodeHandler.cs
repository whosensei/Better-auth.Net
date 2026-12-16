namespace Auth.TwoFactor;

internal sealed class BackupCodeHandler(IFactorStore store, FactorOwner owner, TenantFactorSettings settings,
    RecoveryCodes recovery, IPluginTransactions transactions)
{
    internal Task<AuthResult<BackupCodes>> ReplaceAsync(FactorConfirmation input, IPluginClient client) =>
        HandleAsync(input, client, true);

    internal Task<AuthResult<BackupCodes>> ViewAsync(FactorConfirmation input, IPluginClient client) =>
        HandleAsync(input, client, false);

    private async Task<AuthResult<BackupCodes>> HandleAsync(FactorConfirmation input, IPluginClient client, bool replace)
    {
        var (user, error) = await owner.ConfirmAsync(client, input.CurrentPassword);
        if (user == null) return error!.As<BackupCodes>();
        if (!settings.Policy.AllowRecoveryCodes) return new(403, null);
        if (!user.TwoFactorEnabled) return new(409, null, "TWO_FACTOR_NOT_ENABLED");
        var ct = client.Cancellation;
        var session = (await client.CurrentAsync())!;
        var state = await store.FindAsync(user.Id, ct);
        if (state == null) return new(409, null);
        if (!replace)
        {
            var remaining = recovery.Read(state);
            return remaining == null ? new(409, null, "REGENERATE_BACKUP_CODES") : new(200, new(remaining));
        }

        await using var transaction = await transactions.BeginAsync(ct, repeatableRead: true);
        if (!await client.IsActiveAsync(session)) return new(401, null);
        var codes = recovery.Replace(state, settings.Policy.RecoveryCodeCount);
        if (!await store.SaveAsync(state, ct)) return new(409, null);
        await transaction.CommitAsync(ct);
        return new(200, new(codes));
    }
}
