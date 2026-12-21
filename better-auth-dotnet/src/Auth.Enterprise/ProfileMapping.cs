namespace Auth.Enterprise;

internal static class ProfileMapping
{
    internal const string Persistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

    internal static bool Valid(EnterpriseProvider p)
    {
        static bool Key(string? key) => key is { Length: > 0 and <= 256 } && key == key.Trim() && !key.Any(char.IsControl);
        if (p.Mapping is { } m && (!Key(m.Email) || m.DirectoryExternalId != null && p.Directory == null ||
            p.Oidc != null && m.Email != "email" && m.EmailVerified == null ||
            new[] { m.Name, m.EmailVerified, m.FirstName, m.LastName, m.DirectoryExternalId }.Any(k => k != null && !Key(k)) ||
            m.Extra is { } extra && (extra.Count > 32 || extra.Any(pair => !Key(pair.Key) || !Key(pair.Value))))) return false;
        if (p.NameIdFormat is { } format && (p.Oidc != null || !Key(format) || !Uri.TryCreate(format, UriKind.Absolute, out _) ||
            p.AllowFirstLoginBinding && p.Directory == null && format != Persistent)) return false;
        if (p.OidcOptions is not { } options) return true;
        if (p.Oidc == null || options.TokenAuthentication is not ("client_secret_post" or "client_secret_basic" or "private_key_jwt") ||
            options.KeyId is { } kid && !Key(kid)) return false;
        var scopes = options.Scopes;
        return scopes == null || scopes.Length is > 0 and <= 32 && scopes.Contains("openid") &&
            scopes.Distinct().Count() == scopes.Length && scopes.All(s => s is { Length: > 0 and <= 128 } &&
                s.All(c => c is >= '!' and <= '~' and not '"' and not '\\'));
    }

    internal static Identity? Read(EnterpriseProvider p, string subject, Func<string,string?> read)
    {
        var mapping = p.Mapping ?? new();
        var name = read(mapping.Name ?? (p.Oidc == null ? "displayName" : "name"));
        if (string.IsNullOrWhiteSpace(name))
            name = string.Join(" ", new[] { mapping.FirstName, mapping.LastName }.OfType<string>().Select(read)).Trim();
        var externalId = mapping.DirectoryExternalId == null ? null : read(mapping.DirectoryExternalId);
        if (mapping.DirectoryExternalId != null && (string.IsNullOrWhiteSpace(externalId) ||
            externalId.Length > 256 || externalId != externalId.Trim())) return null;
        Dictionary<string,string>? attributes = null;
        if (mapping.Extra != null)
        {
            attributes = new(StringComparer.Ordinal);
            foreach (var (alias, key) in mapping.Extra)
                if (read(key) is { } value)
                {
                    if (value.Length > 1024) return null;
                    attributes.Add(alias, value);
                }
        }
        return new(subject, read(mapping.Email), name, DirectoryExternalId: externalId, Attributes: attributes);
    }
}
