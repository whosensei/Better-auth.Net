using System.Security.Cryptography;
using System.Text;
using System.Globalization;
using Microsoft.Extensions.Logging;

namespace Auth.TwoFactor;

internal sealed class EmailChallenge(IFactorStore store, IPluginTenant tenant, TenantFactorSettings settings, FactorProtection protection,
    IEnumerable<ICredentialEmailSender> senders, ILogger<EmailChallenge> logger)
{
    internal bool Available(PluginUser user) => settings.Policy.AllowEmail && user.EmailVerified && senders.Any();

    internal static bool CoolingDown(FactorState state, DateTimeOffset now) => state.LastSentAt > now.AddSeconds(-30);

    internal DateTimeOffset ExpiresAt(FactorState state)
    {
        var deadline = state.LastSentAt!.Value.Add(settings.Policy.EmailLifetime);
        return deadline < state.ExpiresAt ? deadline : state.ExpiresAt;
    }

    internal string Prepare(FactorState state, DateTimeOffset now)
    {
        var previous = state.ProtectedEmailCode == null ? null :
            protection.Open(state.User, "email:" + state.ChallengeHash, state.ProtectedEmailCode);
        string code;
        do
        {
            var digits = settings.Policy.EmailDigits;
            code = RandomNumberGenerator.GetInt32((int)Math.Pow(10, digits))
                .ToString("D" + digits, CultureInfo.InvariantCulture);
        } while (code == previous);
        state.ProtectedEmailCode = protection.Seal(state.User, "email:" + state.ChallengeHash, code);
        state.LastSentAt = now;
        return code;
    }

    internal bool Verify(FactorState state, string code, DateTimeOffset now)
    {
        if (code.Length != settings.Policy.EmailDigits || state.LastSentAt == null || now >= ExpiresAt(state) ||
            state.ProtectedEmailCode == null || !Available(state.User))
            return false;
        var expected = protection.Open(state.User, "email:" + state.ChallengeHash, state.ProtectedEmailCode);
        return expected != null && CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(code));
    }

    internal async Task<bool> DeliverAsync(FactorState state, string code, CancellationToken cancellation)
    {
        var message = new CredentialEmail(state.TenantId, tenant.Slug, state.User.Email,
            CredentialPurpose.TwoFactor, code, ExpiresAt(state));
        try
        {
            await senders.Last().SendAsync(message, cancellation);
            return true;
        }
        catch (Exception) when (!cancellation.IsCancellationRequested)
        {
            await store.CancelDeliveryAsync(state, cancellation);
            logger.LogError("MFA delivery failed for tenant {TenantId}", state.TenantId);
            return false;
        }
    }
}
