using Auth.Core.Credentials;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Auth.AspNetCore;

internal sealed class CredentialTokenIssuer(AuthDb db, TimeProvider clock, TenantCredentialPolicy policy,
    ICredentialEmailSender sender, ILogger<CredentialTokenIssuer> logger)
{
    internal async Task<bool> SendAsync(User user, CredentialPurpose purpose, string recipient,
        CancellationToken cancellation, Uri? page = null, string? callback = null)
    {
        if (page != null && page is not { IsAbsoluteUri: true, Scheme: "https", Fragment: "", UserInfo: "" })
            throw new InvalidOperationException("Expected an HTTPS verification page.");
        var tenant = db.Current!;
        var code = OpaqueToken.Generate();
        var hash = OpaqueToken.Hash(code);
        var expires = policy.Current.ExpiresAt(purpose, clock.GetUtcNow());
        var token = await db.CredentialTokens.SingleOrDefaultAsync(
            t => t.UserId == user.Id && t.Purpose == purpose, cancellation);
        if (token == null)
        {
            db.CredentialTokens.Add(new CredentialToken
            {
                TenantId = tenant.Id, UserId = user.Id, Purpose = purpose,
                Recipient = recipient, TokenHash = hash, ExpiresAt = expires,
                CredentialVersion = user.CredentialVersion
            });
        }
        else
        {
            token.Recipient = recipient;
            token.TokenHash = hash;
            token.ExpiresAt = expires;
            token.CredentialVersion = user.CredentialVersion;
        }

        try
        {
            await db.SaveChangesAsync(cancellation);
        }
        catch (DbUpdateException error) when (error is DbUpdateConcurrencyException || error.IsUniqueConflict())
        {
            return false;
        }

        var link = page == null ? null : new UriBuilder(page)
        {
            Fragment = $"token={code}&callbackURL={Uri.EscapeDataString(callback ?? "/")}"
        }.Uri;
        var message = new CredentialEmail(tenant.Id, tenant.Slug, recipient, purpose, code, expires, link);
        try
        {
            await sender.SendAsync(message, cancellation);
            return true;
        }
        catch (Exception) when (!cancellation.IsCancellationRequested)
        {
            // A newer request may have replaced this token while the transport was running.
            await db.CredentialTokens.Where(t => t.TokenHash == hash).ExecuteDeleteAsync(cancellation);
            logger.LogError("Delivery failed for {Purpose} in tenant {TenantId}", purpose, tenant.Id);
            return false;
        }
    }
}
