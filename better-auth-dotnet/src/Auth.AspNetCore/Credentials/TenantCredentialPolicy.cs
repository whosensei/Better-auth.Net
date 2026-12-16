using Auth.Core.Credentials;
using Auth.SqlServer;
using Microsoft.Extensions.Options;

namespace Auth.AspNetCore;

internal sealed class TenantCredentialPolicy(AuthDb db, IOptionsSnapshot<CredentialOptions> options)
{
    // Minimal API dependencies are constructed before the tenant endpoint filter executes.
    private CredentialPolicy? current;
    internal CredentialPolicy Current => current ??= options.Value.ForTenant(db.Current!.Id, db.Current.Slug);
}
