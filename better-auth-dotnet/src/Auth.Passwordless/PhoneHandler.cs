namespace Auth.Passwordless;

internal sealed class PhoneHandler(PhonePolicy policy, PhoneProofs proofs, IPluginTenant tenant,
    IPhoneAccounts accounts, IPrimaryAccounts primary, IProvisioningPipeline provisioning,
    IEnumerable<ITwoFactorGate> gates, TimeProvider clock)
{
    private bool NeedsEmail => tenant.RequireVerifiedEmail || gates.Any(g => g.RequiresVerifiedEmail);

    private Task<AuthResult<SignInOutcome>> StartAsync(PluginUser user, bool password, IPluginClient client) =>
        !user.EmailVerified && NeedsEmail
            ? Task.FromResult(new AuthResult<SignInOutcome>(403, null, "EMAIL_NOT_VERIFIED"))
            : client.StartAsync(user.Id, policy.Fingerprint(password), policy.Value!.RequireMfa);

    internal async Task<AuthResult<SignInOutcome>> SignInAsync(PhoneSignIn input, IPluginClient client)
    {
        if (policy.Value == null || !tenant.AllowPassword) return new(403, null);
        if (!policy.Valid(input.PhoneNumber) || input.Password is not { Length: > 0 and <= 128 }) return new(400, null);
        var check = await accounts.AuthenticateAsync(input.PhoneNumber, input.Password, client.Cancellation);
        if (check.User == null) return check.Error!.As<SignInOutcome>();
        return await StartAsync(check.User, true, client);
    }

    private async Task<(PluginUser? User, AuthFailure? Error)> ConfirmAsync(string? password, IPluginClient client)
    {
        if (client.HasAuthorization || await client.CurrentAsync() is not { } session) return (null, new(401));
        if (tenant.AllowPassword && session.User.HasPassword)
            return await client.ConfirmAsync(password, true);
        return session.SocialProvider != null && session.CreatedAt > clock.GetUtcNow().AddMinutes(-10)
            ? (session.User, null) : (null, new(401));
    }

    internal async Task<AuthResult<SignInOutcome>> VerifyAsync(PhoneVerification input, IPluginClient client)
    {
        var result = await VerifyCoreAsync(input, client);
        if (result.IsSuccess && client.Audit.UserId is Guid id)
            await NotifyAsync(policy.Options.OnVerified, id, input.PhoneNumber, client.Cancellation);
        return result;
    }

    private async Task NotifyAsync(Func<Guid, Guid, string, CancellationToken, Task>? callback, Guid id,
        string number, CancellationToken ct)
    {
        if (callback == null) return;
        try { await callback(tenant.Id, id, number, ct); }
        catch (Exception) { /* A notification failure cannot undo committed credentials. */ }
    }

    private async Task<AuthResult<SignInOutcome>> VerifyCoreAsync(PhoneVerification input, IPluginClient client)
    {
        if (policy.Value is not { } settings) return new(403, null);
        if (input.Name?.Length > 200 || !policy.Valid(input.PhoneNumber)) return new(400, null);
        var ct = client.Cancellation;
        Dictionary<string, string>? fields = null;
        if (input.AdditionalFields is { Count: > 0 } supplied)
        {
            if (input.UpdatePhoneNumber || supplied.Count > 32) return new(400, null);
            fields = new(StringComparer.Ordinal);
            foreach (var (key, value) in supplied)
            {
                if (key.Length is 0 or > 256 || value is not { Length: <= 1024 } ||
                    !settings.RegistrationFields.Contains(key, StringComparer.Ordinal)) return new(400, null);
                fields.Add(key, value);
            }
        }
        PluginUser? target = null;
        if (input.UpdatePhoneNumber)
        {
            var check = await ConfirmAsync(input.CurrentPassword, client);
            if (check.User == null) return check.Error!.As<SignInOutcome>();
            target = check.User;
        }
        var ticket = await proofs.ConsumeAsync(input.PhoneNumber, input.Code, false, ct);
        if (ticket == null) return new(400, null, "INVALID_OR_EXPIRED_CODE");
        var owner = await accounts.FindAsync(input.PhoneNumber, ct);
        if (owner?.Id != ticket.OwnerId || owner?.CredentialVersion != ticket.Version ||
            owner?.SuspendedUntil > clock.GetUtcNow()) return new(400, null);

        if (target != null)
        {
            if (owner != null) return new(409, null, "PHONE_NUMBER_ALREADY_EXISTS");
            var result = await ChangeAsync(target, input.PhoneNumber, client);
            return result.IsSuccess ? new(200, new(target.Profile with { PhoneNumber = input.PhoneNumber }))
                : new(result.StatusCode, null, result.ErrorCode);
        }
        if (owner != null)
        {
            client.Audit.UserId = owner.Id;
            return input.DisableSession ? new(200, new(owner.Profile)) : await StartAsync(owner, false, client);
        }
        if (!settings.SignUpOnVerification) return new(404, null, "PHONE_NUMBER_NOT_FOUND");
        if (NeedsEmail) return new(403, null, "EMAIL_NOT_VERIFIED");
        var email = AccountEmail.Normalize(policy.Options.TemporaryEmail(tenant.Id, input.PhoneNumber));
        if (email == null || !await primary.CanRegisterAsync(email, ct)) return new(403, null);
        var name = string.IsNullOrWhiteSpace(input.Name) ? "Member" : input.Name.Trim();
        return await provisioning.RunAsync<SignInOutcome>(
            new(tenant.Id, ProvisioningSource.PhoneNumber, email, name, Subject: input.PhoneNumber, Attributes: fields), null,
            async displayName =>
            {
                var created = accounts.Create(input.PhoneNumber, email, displayName);
                client.Audit.UserId = created.Id;
                if (!input.DisableSession) return (created.Id, await StartAsync(created, false, client));
                await accounts.SaveAsync(ct);
                return (created.Id, new AuthResult<SignInOutcome>(200, new(created.Profile)));
            }, ct);
    }

    internal async Task<AuthResult<Confirmation>> ResetAsync(PhoneReset input, IPluginClient client)
    {
        if (policy.Value == null || !tenant.AllowPassword) return new(403, null);
        var ct = client.Cancellation;
        if (!policy.Valid(input.PhoneNumber)) return new(400, null);
        if (await accounts.CheckPasswordAsync(input.NewPassword, ct) is { } denied) return denied.As<Confirmation>();
        var ticket = await proofs.ConsumeAsync(input.PhoneNumber, input.Otp, true, ct);
        if (ticket?.OwnerId == null || await accounts.FindAsync(input.PhoneNumber, ct) is not { } owner ||
            owner.Id != ticket.OwnerId || owner.CredentialVersion != ticket.Version)
            return new(400, null, "INVALID_OR_EXPIRED_CODE");
        client.Audit.UserId = owner.Id;
        var result = await accounts.ResetAsync(owner, input.NewPassword, ct);
        if (result.IsSuccess) await NotifyAsync(policy.Options.OnPasswordReset, owner.Id, input.PhoneNumber, ct);
        return result;
    }

    internal async Task<AuthResult<Confirmation>> RemoveAsync(PhoneRemoval input, IPluginClient client)
    {
        if (policy.Value == null) return new(403, null);
        var (owner, error) = await ConfirmAsync(input.CurrentPassword, client);
        if (owner == null) return error!.As<Confirmation>();
        if (owner.Profile.PhoneNumber == null || !owner.EmailVerified) return new(403, null);
        return await ChangeAsync(owner, null, client);
    }

    private async Task<AuthResult<Confirmation>> ChangeAsync(PluginUser user, string? number, IPluginClient client)
    {
        client.Audit.UserId = user.Id;
        client.Audit.Action = number == null ? "phone.remove" : "phone.change";
        var result = await accounts.ChangeAsync(user, number, client.Cancellation);
        if (result.IsSuccess) client.ClearSession();
        return result;
    }
}
