namespace Auth.Core;

/// <summary>Resolves a single tenant label below a configured DNS domain.</summary>
public static class TenantHost
{
    /// <summary>Returns null for invalid, reserved or unrelated hosts.</summary>
    public static string? Resolve(string host, string domain)
    {
        var suffix = "." + domain;
        if (!host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            return null;

        var slug = host[..^suffix.Length].ToLowerInvariant();
        if (slug is "admin" or "www" || slug.Length is < 1 or > 63 ||
            slug.StartsWith('-') || slug.EndsWith('-'))
            return null;

        return slug.All(c => char.IsAsciiLetterOrDigit(c) || c == '-') ? slug : null;
    }
}
