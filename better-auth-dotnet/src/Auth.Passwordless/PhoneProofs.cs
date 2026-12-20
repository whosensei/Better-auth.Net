using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Auth.Passwordless;

internal sealed class PhoneProofs(PhonePolicy policy, IPluginTenant tenant, IPhoneAccounts accounts,
    IEmailProofStore proofs, IPluginProtection keys, TimeProvider clock)
{
    private static readonly AuthResult<Confirmation> Accepted = new(200, new());
    private static string Kind(bool reset) => reset ? "phone-reset" : "phone-verify";
    private string Purpose => policy.Options.VerifyOtp == null ? "phone-proof.v1" : "phone-provider.v1";

    internal async Task<AuthResult<Confirmation>> SendAsync(string number, bool reset, IPluginClient client)
    {
        if (policy.Value is not { } settings || reset && !tenant.AllowPassword) return new(403, null);
        if (!policy.Valid(number)) return new(400, null, "INVALID_PHONE_NUMBER");
        if (policy.Options.SendOtp is not { } send) return new(503, null);
        var ct = client.Cancellation;
        var owner = await accounts.FindAsync(number, ct);
        var now = clock.GetUtcNow();
        if (reset && owner == null || owner?.SuspendedUntil > now) return Accepted;
        client.Audit.UserId = owner?.Id;
        var code = policy.Options.VerifyOtp != null ? OpaqueToken.Generate() :
            RandomNumberGenerator.GetInt32((int)Math.Pow(10, settings.Digits)).ToString("D" + settings.Digits, CultureInfo.InvariantCulture);
        var kind = Kind(reset);
        var secret = keys.Seal(code, Purpose, tenant.Id.ToString(), kind, number);
        var ticket = new EmailTicket(number, kind, secret, owner?.Id, owner?.CredentialVersion,
            now, now.AddSeconds(settings.LifetimeSeconds));
        try
        {
            if (!await proofs.IssueAsync(ticket, TimeSpan.FromSeconds(settings.ResendSeconds), ct)) return Accepted;
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            // A failed recovery write must not disclose whether the destination has an account.
            return reset ? Accepted : new(503, null);
        }
        try
        {
            await send(new(tenant.Id, tenant.Slug, number, code, reset, ticket.ExpiresAt), ct);
            return Accepted;
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            await proofs.CancelAsync(ticket, ct);
            return reset ? Accepted : new(503, null);
        }
    }

    internal Task<EmailTicket?> ConsumeAsync(string number, string code, bool reset, CancellationToken ct)
    {
        if (policy.Value is not { } settings || !policy.Valid(number) || code is not { Length: > 0 and <= 64 })
            return Task.FromResult<EmailTicket?>(null);
        var kind = Kind(reset);
        if (policy.Options.VerifyOtp is { } verify)
            return proofs.RedeemExternalAsync(number, kind, async ticket =>
            {
                var reference = keys.Open(ticket.ProtectedCode, Purpose, tenant.Id.ToString(), kind, number);
                if (reference == null) return false;
                try
                {
                    return await verify(new(tenant.Id, tenant.Slug, number, reference, reset, ticket.ExpiresAt), code, ct);
                }
                catch (Exception) when (!ct.IsCancellationRequested) { return false; }
            }, settings.AllowedAttempts, ct);
        return proofs.RedeemAsync(number, kind, ticket =>
        {
            var expected = keys.Open(ticket.ProtectedCode, Purpose, tenant.Id.ToString(), kind, number);
            return expected != null && CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(code), Encoding.UTF8.GetBytes(expected));
        }, settings.AllowedAttempts, ct);
    }
}
