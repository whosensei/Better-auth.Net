namespace Auth.Passwordless;

using System.Security.Cryptography;
using System.Globalization;

internal sealed class EmailIssuer(EmailPolicy policy, IOptionsSnapshot<PasswordlessOptions> options, IPluginTenant tenant, IPrimaryAccounts accounts,
    IEmailProofStore proofs, IPluginProtection keys, IEnumerable<ICredentialEmailSender> senders, TimeProvider clock)
{
    private static readonly AuthResult<Confirmation> Accepted = new(200, new Confirmation());

    internal async Task<AuthResult<Confirmation>> SendAsync(EmailChallengeRequest input, IPluginClient client)
    {
        var email = AccountEmail.Normalize(input.Email);
        var purpose = input.Type switch
        {
            "magic-link" => CredentialPurpose.MagicLink,
            "sign-in" => CredentialPurpose.SignInOtp,
            "email-verification" => CredentialPurpose.VerifyEmail,
            "forget-password" => CredentialPurpose.ResetPassword,
            "change-email" => CredentialPurpose.ChangeEmail,
            _ => (CredentialPurpose?)null
        };
        if (email == null || purpose == null) return new(400, null);
        var settings = policy.Value;
        if (settings == null || !(input.Type == "magic-link" ? settings.MagicLinks : settings.EmailOtp)) return new(403, null);
        if (senders.LastOrDefault() is not { } sender) return new(503, null);
        var ct = client.Cancellation;
        var owner = await accounts.FindAsync(email, ct);
        var now = clock.GetUtcNow();
        if (input.Type == "change-email")
        {
            var check = await client.ConfirmAsync(input.CurrentPassword, passwordRequired: false);
            if (check.User == null) return check.Error!.As<Confirmation>();
            if (owner != null) return Accepted;
            owner = check.User;
        }
        else if (owner == null && (input.Type is not ("magic-link" or "sign-in") ||
                 !settings.AllowSignUp || !await accounts.CanRegisterAsync(email, ct))) return Accepted;
        if (owner?.SuspendedUntil > now || (purpose == CredentialPurpose.ResetPassword && !tenant.AllowPassword)) return Accepted;
        client.Audit.UserId = owner?.Id;
        var code = input.Type == "magic-link" ? OpaqueToken.Generate() :
            RandomNumberGenerator.GetInt32((int)Math.Pow(10, settings.Digits)).ToString("D" + settings.Digits, CultureInfo.InvariantCulture);
        Uri? link = null;
        if (purpose == CredentialPurpose.MagicLink)
        {
            var page = options.Value.LinkPage(tenant.Id, tenant.Slug);
            if (page is not { IsAbsoluteUri: true, Scheme: "https", Fragment: "", UserInfo: "" }) return new(503, null);
            link = new UriBuilder(page) { Fragment = $"email={Uri.EscapeDataString(email)}&code={code}" }.Uri;
        }
        var ticket = new EmailTicket(email, input.Type, keys.Seal(code, "email-proof.v1", tenant.Id.ToString(), input.Type, email),
            owner?.Id, owner?.CredentialVersion, now, now.AddSeconds(settings.LifetimeSeconds));
        if (!await proofs.IssueAsync(ticket, TimeSpan.FromSeconds(settings.ResendSeconds), ct)) return Accepted;
        try
        {
            await sender.SendAsync(new(tenant.Id, tenant.Slug, email, purpose.Value, code, ticket.ExpiresAt, link), ct);
            return Accepted;
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            await proofs.CancelAsync(ticket, ct);
            return new(503, null);
        }
    }
}
