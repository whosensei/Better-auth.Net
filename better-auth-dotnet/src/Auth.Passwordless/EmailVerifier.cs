namespace Auth.Passwordless;

using System.Security.Cryptography;
using System.Text;

internal sealed class EmailVerifier(IProvisioningPipeline provisioning, EmailPolicy policy, IPluginTenant tenant, IPrimaryAccounts accounts,
    IEmailProofStore proofs, IPluginProtection keys, TimeProvider clock)
{
    private Task<EmailTicket?> ConsumeAsync(string kind, EmailRedemption input, CancellationToken ct)
    {
        var email = AccountEmail.Normalize(input.Email);
        var settings = policy.Value;
        if (settings == null || !(kind == "magic-link" ? settings.MagicLinks : settings.EmailOtp) ||
            email == null || input.Code is not { Length: > 0 and <= 64 }) return Task.FromResult<EmailTicket?>(null);
        return proofs.RedeemAsync(email, kind, ticket =>
        {
            var expected = keys.Open(ticket.ProtectedCode, "email-proof.v1", tenant.Id.ToString(), kind, email);
            return expected != null && CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(input.Code), Encoding.UTF8.GetBytes(expected));
        }, settings.Attempts, ct);
    }

    internal async Task<AuthResult<SignInOutcome>> SignInAsync(EmailRedemption input, bool link, IPluginClient client)
    {
        if (!string.IsNullOrEmpty(input.PhoneNumber)) return new(400, null, "PHONE_NUMBER_REQUIRES_VERIFICATION");
        if (input.Name?.Length > 200) return new(400, null);
        var ct = client.Cancellation;
        var kind = link ? "magic-link" : "sign-in";
        var ticket = await ConsumeAsync(kind, input, ct);
        if (ticket == null) return new(401, null, "INVALID_OR_EXPIRED_CODE");
        var current = await accounts.FindAsync(ticket.Email, ct);
        if (current?.Id != ticket.OwnerId || current?.CredentialVersion != ticket.Version ||
            current?.SuspendedUntil > clock.GetUtcNow()) return new(401, null);
        if (current is { HasPassword: true, EmailVerified: false }) return new(403, null, "EMAIL_NOT_VERIFIED");
        if (current == null && (!policy.Value!.AllowSignUp || !await accounts.CanRegisterAsync(ticket.Email, ct)))
            return new(403, null);
        var name = string.IsNullOrWhiteSpace(input.Name) ? ticket.Email.Split('@')[0] : input.Name.Trim();
        if (current == null)
        {
            var source = link ? ProvisioningSource.MagicLink : ProvisioningSource.EmailOtp;
            return await provisioning.RunAsync<SignInOutcome>(new(tenant.Id, source, ticket.Email, name), null, async displayName =>
            {
                var created = accounts.Verify(ticket.Email, displayName, null);
                return (created.Id, await client.StartAsync(created.Id, policy.Fingerprint(kind), policy.Value!.RequireMfa));
            }, ct);
        }
        var user = accounts.Verify(ticket.Email, name, current.Id);
        return await client.StartAsync(user.Id, policy.Fingerprint(kind), policy.Value!.RequireMfa);
    }

    internal async Task<AuthResult<Confirmation>> ConfirmAsync(string kind, EmailRedemption input, IPluginClient client)
    {
        if (kind is not ("change-email" or "email-verification" or "forget-password")) return new(400, null);
        var session = kind == "change-email" ? await client.CurrentAsync() : null;
        if (kind == "change-email" && (client.HasAuthorization || session == null)) return new(401, null);
        var ticket = await ConsumeAsync(kind, input, client.Cancellation);
        if (ticket == null || (session != null && session.User.Id != ticket.OwnerId)) return new(400, null);
        client.Audit.UserId = ticket.OwnerId;
        client.Audit.Action = kind switch
        {
            "change-email" => "email.change",
            "forget-password" => "password.reset",
            _ => "email.verify"
        };
        var result = await accounts.ApplyAsync(ticket, input.NewPassword, client.Cancellation);
        if (result.IsSuccess && session != null) client.ClearSession();
        return result;
    }
}
