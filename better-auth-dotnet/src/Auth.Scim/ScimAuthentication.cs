namespace Auth.Scim;

using System.Security.Cryptography;

internal sealed record DirectoryAccess(ScimDirectory Directory, Guid? Credential = null);

internal sealed class ScimAuthentication(IPluginTenant tenant, IOptionsSnapshot<ScimOptions> options,
    TimeProvider clock, IScimConnectionStore? catalog = null)
{
    internal async Task<AuthResult<DirectoryAccess>> ResolveAsync(ScimRequest request, CancellationToken ct)
    {
        var token = request.Bearer;
        if (token is not { Length: > 0 and <= 16384 } || token.Any(c => c < '!' || c > '~' || c == ','))
            return new(401, null);
        var groups = string.Equals(request.Resource, "Groups", StringComparison.OrdinalIgnoreCase);
        var required = request.Method == "GET"
            ? groups ? ScimScopes.GroupsRead : ScimScopes.UsersRead
            : groups ? ScimScopes.GroupsWrite : ScimScopes.UsersWrite;
        var settings = options.Value;
        var now = clock.GetUtcNow();
        var digest = OpaqueToken.Hash(token);
        if (token.StartsWith(ConnectionHandler.Prefix, StringComparison.Ordinal))
        {
            if (catalog == null || token.Length != ConnectionHandler.Prefix.Length + OpaqueToken.Length ||
                await catalog.AuthenticateAsync(digest, now, ct) is not { } principal ||
                !settings.ApproveDomain(tenant.Id, principal.Domain)) return new(401, null);
            return Authorize(new(principal.Directory, principal.Domain), principal.Scopes, principal.Credential);
        }

        var directories = settings.ForTenant(tenant.Id, tenant.Slug);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var hash = Convert.FromHexString(digest);
        AuthResult<DirectoryAccess>? result = null;
        foreach (var directory in directories)
        {
            if (directory.Id is not { Length: > 0 and <= 64 } || directory.Id.Trim() != directory.Id ||
                ConnectionHandler.ValidId(directory.Id) || !ids.Add(directory.Id)) return new(401, null);
            if (directory.TokenHash != null && Matches(directory.TokenHash))
            {
                if (result != null) return new(401, null);
                result = new(200, new(directory));
            }
            foreach (var bearer in directory.Credentials ?? [])
            {
                if (!Matches(bearer.TokenHash)) continue;
                if (result != null || bearer.Expires <= now) return new(401, null);
                result = Authorize(directory, bearer.Scopes);
            }
        }
        if (result != null) return result;
        if (settings.VerifyOAuth == null) return new(401, null);
        ScimOAuthPrincipal? verified;
        try { verified = await settings.VerifyOAuth(tenant.Id, token, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { return new(503, null); }
        if (verified == null || verified.TenantId != tenant.Id || verified.Expires <= clock.GetUtcNow() ||
            directories.SingleOrDefault(d => d.Id == verified.Directory) is not { } target) return new(401, null);
        return Authorize(target, verified.Scopes);

        bool Matches(string fingerprint) => token.Length is >= 32 and <= 512 &&
            fingerprint is { Length: 64 } && fingerprint.All(char.IsAsciiHexDigit) &&
            CryptographicOperations.FixedTimeEquals(hash, Convert.FromHexString(fingerprint));

        AuthResult<DirectoryAccess> Authorize(ScimDirectory directory, string[] scopes, Guid? credential = null)
        {
            if (!ConnectionHandler.ValidScopes(scopes)) return new(401, null);
            return scopes.Contains(required) ? new(200, new(directory, credential)) : new(403, null);
        }
    }
}
